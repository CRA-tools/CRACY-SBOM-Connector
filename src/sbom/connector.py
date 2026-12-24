"""The SBOM connector: each stream target is a git repository, a container
image or an uploaded SBOM document (source_url sbom:<target id>/<file name>), scanned by Syft on a schedule or on Run scan, matched by Grype, and
published on its outputs (Packages, Relationships, Metadata, Vulnerabilities
and each analyser's own)."""

import copy
import hashlib
import json
import os
import re
import shutil
import tempfile
import threading
import time
import traceback
import uuid

from otconn_sdk import Connector, now_ms

from . import analysers as an
from . import policy, pyresolve, repo, scan, store, tools, unpack, vulndb

MANIFEST = os.path.join(tools.ROOT, "connector.json")
CHUNK_BYTES = 1 << 20  # about this much JSON per rows event (the line limit is 4 MiB)
ROWS_PER_SECOND = 5000  # the host takes at most 10 000 values a second per connection
TICK = 2.0
RETRY_AFTER_FAILURE = 3600
PRUNE_EVERY = 24 * 3600
# The value address that tells the vulnerability database's date and size (the
# SBOM app's Feeds page); a copy that could not be read is tried again.
DB_ADDRESS = {"name": "vulnerability-database"}
DB_RETRY = 600

SCAN_FULL, SCAN_REMATCH = "full", "rematch"
# metadata.vuln_status: whether the scan matched vulnerabilities, so that an app
# never reads "0 vulnerabilities" from a scan that did not match (T1921).
VULN_MATCHED, VULN_WAITING, VULN_PREDATES, VULN_OFF = "matched", "waiting", "predates", "off"
# The Metadata output's url_type words (those of the platform's former
# built-in Syft connection, kept).
METADATA_URL_TYPE = {policy.REPOSITORY: "github", policy.IMAGE: "docker", policy.SBOM: "sbom"}
# The scan's own row on the analysers output: scanning when a scan
# starts (its words the scan's time limit in seconds, 1.2.14), then failed with
# its reason, ok after a scan that ended well, or cancelled; never kept, never replayed.
SCAN_ROW = "scan"
# A user:password@ part of any URL in an outside tool's words.
_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@]+@")


def _redact(words, secrets):
    """words with every secret value of the target and any credential written
    into a URL replaced by ***: the scan row is read by every member of the app."""
    for v in sorted((v for v in (secrets or {}).values() if isinstance(v, str) and v), key=len, reverse=True):
        words = words.replace(v, "***")
    return _USERINFO.sub(r"\1***@", words)


# An absolute path in words: a "/" not inside a URL ("https://h/p") or a
# relative path ("a/b"), up to a space, a quote or a bracket (T1965). Only one
# whose first folder exists on the edge is the edge's own: a server's path
# quoted without its host ("GET /v2/owner/image") stays.
_PATH = re.compile(r"(?<![\w.~/-])/(?!/)[^\s'\"<>()\[\]{},;|]*")


def _unpath(words, t, tmp_dir):
    """words with every path of the edge replaced by what the person knows
    (T1965), after the secrets were replaced (CC-108): the uploaded
    document's path by its file's name, a path in the
    scan's copy of the source by the path within the source (the copy itself
    by the source's address), any other absolute path by its last name. The
    cause stays; the connection's log keeps the full words."""
    # Each path is also matched in its resolved form (a symlink, a ".."), as a
    # tool may quote it (T1998): the upload never reads as its stored name.
    fetch = name = None
    if t.kind == policy.SBOM and t.fetch:
        doc = t.address.get(policy.DOCUMENT)
        fetch, name = os.path.realpath(t.fetch), (doc.get("name") if isinstance(doc, dict) else "") or "the uploaded file"
        for f in sorted({t.fetch, fetch}, key=len, reverse=True):
            words = words.replace(f, name)
    works = sorted({os.path.join(d, "scan-") for d in (tmp_dir, os.path.realpath(tmp_dir)) if tmp_dir})

    def one(m):
        p, end = m.group(0), ""
        while p and p[-1] in ".:":
            p, end = p[:-1], p[-1] + end
        if p.rstrip("/") == "" or not os.path.isdir("/" + p.lstrip("/").split("/", 1)[0]):
            return m.group(0)
        for q in (p, os.path.realpath(p)):
            if q == fetch:
                return name + end
            work = next((w for w in works if q.startswith(w)), None)
            inside = work and re.search(r"/tree(/|$)", q[len(work):])
            if inside:
                rel = q[len(work) + inside.end():].strip("/")
                return (rel or _redact(t.url, t.secrets)) + end
        return (os.path.basename(p.rstrip("/")) or p) + end
    return _PATH.sub(one, words)


def _limits():
    try:
        with open(MANIFEST) as fh:
            lim = json.load(fh).get("limits") or {}
    except (OSError, ValueError):
        lim = {}
    return int(lim.get("memory_mb") or 2048), max(1, int(lim.get("cpu") or 1))


def _canon(address):
    return json.dumps(address, sort_keys=True, separators=(",", ":"))


class Target:
    def __init__(self, tid, address, secrets):
        self.id, self.address, self.secrets = tid, address, secrets or {}
        self.url = address.get("url", "")
        if address.get("url_type") == policy.SBOM:  # its target and file, never its path:
            doc = address.get(policy.DOCUMENT)  # unique per target, two bom.json stay two sources
            self.url = "sbom:%s/%s" % (tid, doc.get("name", "") if isinstance(doc, dict) else "")
        self.error = ""
        try:
            self.kind, self.fetch = policy.check(address)
        except policy.BadTarget as e:
            self.kind, self.fetch, self.error = address.get("url_type", ""), "", str(e)
        self.key = tid + "\0" + _canon(address)  # a changed address starts afresh
        self.next_at = 0.0
        self.queued = False
        self.run_scan = False
        self.published = False  # rows sent since this runtime started
        self.reported_ok = False  # this scan's scan row said ok (T1906)
        self.scanning = False  # from a scan's start until its ok, failed or cancelled row is out
        self.cancel = None
        self.cut_short = False  # its last scan ended cancelled (T2008)
        # The copy this target was last scanned without ("" folder, or one
        # Grype found no valid database in); None once matched. A new copy
        # re-matches it at once, not at its next poll (T1921).
        self.waiting_on = None

    def poll(self):
        v = self.address.get("poll_interval_sec")
        return 86400 if v is None else max(0, int(v))


class SbomConnector(Connector):
    def __init__(self):
        self.lock = threading.Condition()
        self.targets = {}
        self.queue = []
        self.stopping = False
        self.worker = None
        self.reporter = None  # tells the vulnerability database's date and size
        self.settings = {}
        self.memory_mb, self.cpus = _limits()
        self.last_prune = 0.0
        self.db = None
        self.db_cancel = tools.Cancel()
        self.db_told = None  # the value last told of the database, for read
        self.dates_unread = set()  # the copies (db.folder) whose missing dates were logged
        self.tmp_dir = ""  # init sets it; failure words name no path under it (T1965)

    # --- contract ---------------------------------------------------------

    def init(self, args):
        self.settings = args.get("settings") or {}
        state = args.get("state_dir") or os.environ.get("OTCONN_STATE_DIR") or os.getcwd()
        self.state_dir = state
        self.data_dir = os.environ.get("OTCONN_DATA_DIR") or os.path.join(state, "data")
        self.tmp_dir = os.environ.get("TMPDIR") or os.path.join(state, "tmp")
        self.cache_dir = os.path.join(state, "cache")
        for d in (self.data_dir, self.tmp_dir, self.cache_dir):
            os.makedirs(d, exist_ok=True)
        self.store = store.Store(self.data_dir)
        self.collections = unpack.Collections(self.cache_dir, unpack.connector_version(), self.log)
        vulndb.forget_own(state, self.log)
        self.db = vulndb.SharedDB(os.environ.get("OTCONN_SHARED_DIR", ""))
        return {}

    def start(self, args):
        subs = args.get("subscriptions") or []
        refused = []
        with self.lock:
            seen = set()
            restarted = self.worker is None  # this runtime's first start
            for s in subs:
                if s.get("kind", "stream") != "stream" or not s.get("target"):
                    continue
                tid, address = s["target"], s.get("address") or {}
                seen.add(tid)
                old = self.targets.get(tid)
                if old and old.address == address and old.secrets == (s.get("secrets") or {}):
                    continue
                if old and old.cancel:
                    old.cancel.set(an.W_CHANGED)
                t = Target(tid, address, s.get("secrets"))
                if old:
                    t.published = old.published and old.key == t.key
                elif restarted:
                    self._keep_schedule(t)
                self.targets[tid] = t
                if t.error:
                    self.log("target %s is not scanned: %s" % (t.url, t.error), "error")
                    refused.append(t)
            for tid in list(self.targets):
                if tid not in seen:
                    t = self.targets.pop(tid)
                    if t.cancel:
                        t.cancel.set(an.W_CHANGED)
            self.queue = [q for q in self.queue if q in self.targets]
            self.collections.start()
            if self.worker is None:
                self.worker = threading.Thread(target=self._loop, name="sbom-worker", daemon=True)
                self.worker.start()
            if self.reporter is None:
                self.reporter = threading.Thread(target=self._report_db, name="sbom-vulndb", daemon=True)
                self.reporter.start()
            self.lock.notify_all()
        # Reported outside the lock: the row's write may wait on the host socket.
        for t in refused:
            self._report(t, an.FAILED, t.error)
        self._status()
        return {}

    def _keep_schedule(self, t):
        """A target the runtime finds at its first start is due when its last
        scan's interval ends, not at once (T2005, CC-108): only one added or
        changed while it runs, never scanned, cut short by the restart, or
        scanned with Match vulnerabilities set otherwise, scans at once
        (otdots-ent CC-108, T2005)."""
        state = self.store.load(t.key) or {}
        if not state.get("at") or not state.get("vuln_status") or state.get("cut") \
                or state.get("vulns_on") != self._vulns_on():
            return  # never scanned, kept before 1.2.2, cut short, or Match vulnerabilities changed: at once
        if state["vuln_status"] == VULN_WAITING:
            # Matched again as soon as the edge has another copy than the one
            # it was scanned without (T1921); a 1.2.6 state names none (T2008).
            t.waiting_on = state.get("waiting_on") or ""
        poll = t.poll()
        t.next_at = state["at"] + poll if poll else None

    def _timeout(self):
        return int(self.settings.get("timeout_sec", 600))

    def _report_db(self):
        """Pushes the vulnerability database's date and size: at the start,
        then when the edge has another copy or the outcome changes. Beside the
        scans, so a long one does not hold it back. The edge drops the value
        where no tag is bound to its address."""
        told, copy, again = None, None, 0.0
        while not self.stopping and self.db is not None:
            now = self.db.copy()
            if told is None or now != copy or (again and time.monotonic() >= again):
                try:
                    got = self.db.status(self.db_cancel)
                except tools.Stopped:
                    return
                except Exception as e:  # a bug: said, and tried again
                    self.log("the vulnerability database's status: %s" % traceback.format_exc(limit=5), "error")
                    got = {"built": "", "rows": None,
                           "reason": "the connector failed (%s); its log has the detail" % type(e).__name__}
                copy = now
                again = time.monotonic() + DB_RETRY if got["reason"] and now else 0.0
                if got != told:
                    self.db_told = {"address": DB_ADDRESS, "value": json.dumps(got, separators=(",", ":")),
                                    "timestamp": now_ms()}
                    self.values([self.db_told])
                    told = got
            with self.lock:
                if not self.stopping:
                    self.lock.wait(TICK)

    def read(self, args):
        """The edge reads a bound value address at its poll interval, and at
        once when a tag is bound: the value last told, so a tag bound after
        the push has it too. None before the first one was told."""
        told = self.db_told
        return {"values": [told for a in args.get("addresses") or [] if told and a == DB_ADDRESS]}

    def _vulns_on(self):
        return bool(self.settings.get("vulnerabilities", True))

    def _status(self):
        """The connection's status line: its targets; down, in words, on an
        edge that predates shared data while vulnerabilities are on."""
        with self.lock:
            bad = sum(1 for t in self.targets.values() if t.error)
            words = "%d targets%s" % (len(self.targets), "; %d not scanned" % bad if bad else "")
        if self._vulns_on() and self.db is not None and self.db.predates():
            self.link(False, vulndb.PREDATES)
        else:
            self.link(True, words)

    def stop(self, args):
        with self.lock:
            self.stopping = True
            running = [t for t in self.targets.values() if t.cancel]
            waiting = [t for t in self.targets.values() if t.queued and not t.cancel]
            for t in running:
                t.cancel.set(an.W_STOPPED)
            self.db_cancel.set(an.W_STOPPED)
            self.lock.notify_all()
        if self.worker:
            self.worker.join(8)
        # The platform restarts the runtime on every save (Add Repo included):
        # a scan it cut short, or one waiting, runs at once in the next (T2005).
        # The worker starts no scan once stopping is set, so a waiting target's
        # store is the stop's alone. A running one is marked only when its scan
        # ended cancelled, and left alone while it still runs: it may yet write
        # its own state (T2008, CC-108).
        alive = self.worker is not None and self.worker.is_alive()
        cut = waiting if alive else waiting + [t for t in running if t.cut_short or t.queued]
        for t in cut:
            state = self.store.load(t.key)
            if state:
                try:
                    self.store.save(t.key, dict(state, cut=True))
                except OSError as e:
                    self.log("could not keep that the scan of %s was cut short: %s" % (t.url, e), "warn")
        return {}

    def health(self, args):
        return {}

    def test(self, args):
        missing = [os.path.basename(p) for p in (tools.SYFT, tools.GRYPE, tools.FETCH)
                   if not os.access(p, os.X_OK)]
        if missing:
            return {"connected": False, "reason": "missing from this package: " + ", ".join(missing)}
        words = []
        for name, argv in (("Syft", [tools.SYFT, "version"]), ("Grype", [tools.GRYPE, "version"])):
            try:
                out, _ = tools.run(argv, 20, what=name)
            except tools.ToolFailed as e:
                return {"connected": False, "reason": str(e)}
            ver = next((l.split()[-1] for l in out.decode("utf-8", "replace").splitlines()
                        if l.startswith("Version:")), "?")
            words.append("%s %s" % (name, ver))
        return {"connected": True, "reason": ", ".join(words) + " ready"}

    def action(self, args):
        if args.get("name") != "run_scan":
            raise ValueError("this connector has no action %r" % args.get("name"))
        with self.lock:
            t = self.targets.get(args.get("target") or "")
            if t is None:
                raise ValueError("that target is not running on this connection")
            if t.error:
                raise ValueError(t.error)
            if t.scanning and not t.cancel.is_set():
                raise ValueError("a scan of %s is already running: its result shows when it ends"
                                 % _redact(t.url, t.secrets))
            t.run_scan = True
            if t.cancel and not t.cancel.is_set() and not t.queued:
                t.cancel.set(an.W_REPLACED)
            self._enqueue(t, front=True)
            self.lock.notify_all()
        return {"message": "Scan of %s started" % t.url}

    # --- scheduling -------------------------------------------------------

    def _enqueue(self, t, front=False):
        if t.queued:
            if front and t.id in self.queue:
                self.queue.remove(t.id)
                self.queue.insert(0, t.id)
            return
        t.queued = True
        if front:
            self.queue.insert(0, t.id)
        else:
            self.queue.append(t.id)

    def _loop(self):
        while True:
            with self.lock:
                while not self.stopping:
                    now = time.time()
                    for t in self.targets.values():
                        if not t.error and not t.queued and t.next_at is not None and t.next_at <= now:
                            self._enqueue(t)
                    self._copy_arrived()
                    if self.queue:
                        break
                    self.lock.wait(TICK)
                if self.stopping:
                    return
                t = self.targets.get(self.queue.pop(0))
                if t is None:
                    continue
                t.queued = False
                run_scan, t.run_scan = t.run_scan, False
                t.cancel = tools.Cancel()
                t.reported_ok = False
                t.cut_short = False
                t.scanning = True
            ok = False
            self._report(t, an.SCANNING, str(self._timeout()))
            try:
                self._scan(t, run_scan)
                ok = True
            except tools.Stopped:
                t.cut_short = True
                if not t.reported_ok:  # cancelled in the analysers: the scan itself ended well
                    self._report(t, an.CANCELLED)
            except (tools.ToolFailed, ValueError, OSError) as e:
                self.log("scan of %s failed: %s" % (t.url, e), "error")
                self._report_failed(t, str(e))
            except Exception as e:  # a bug: logged, the next target still runs
                self.log("scan of %s failed: %s" % (t.url, traceback.format_exc(limit=5)), "error")
                self._report_failed(t, "the connector failed (%s); its log has the detail" % type(e).__name__)
            with self.lock:
                t.cancel = None
                t.scanning = False
                if self.targets.get(t.id) is t:
                    poll = t.poll()
                    if ok:
                        t.next_at = time.time() + poll if poll else None
                    else:
                        t.next_at = time.time() + (min(poll, RETRY_AFTER_FAILURE) if poll else RETRY_AFTER_FAILURE)
                if time.time() - self.last_prune > PRUNE_EVERY:
                    self.last_prune = time.time()
                    try:
                        self.store.prune([x.key for x in self.targets.values()],
                                         int(self.settings.get("retain_days", 180)))
                    except OSError as e:
                        self.log("could not prune the SBOM store: %s" % e, "warn")

    def _copy_arrived(self):
        """Queues every target scanned without a copy once the edge has a new
        one (self.lock held): on an empty edge the first scans run before the
        updater's first download ends, and their next poll is a day away."""
        waiting = [t for t in self.targets.values() if t.waiting_on is not None]
        if not waiting or not self._vulns_on() or self.db is None:
            return
        copy = self.db.copy()
        if not copy:
            return
        for t in waiting:
            if t.waiting_on != copy:
                t.waiting_on = None
                if not t.error:
                    self._enqueue(t)

    # --- publishing -------------------------------------------------------

    def _dates_missing(self, db, url, why):
        """Log once per copy why its published dates cannot be read."""
        if why and db.folder not in self.dates_unread:
            self.dates_unread.add(db.folder)
            self.log("%s: its vulnerabilities have no published_date (logged once for this copy): %s"
                     % (url, why), "warn")

    def _send_rows(self, t, output, rows, cancel):
        if not rows:
            self.rows(t.id, output, [])
            return
        chunk, size = [], 0
        for r in rows:
            n = len(json.dumps(r, separators=(",", ":"))) + 1
            if chunk and size + n > CHUNK_BYTES:
                self._flush(t, output, chunk, cancel)
                chunk, size = [], 0
            chunk.append(r)
            size += n
        if chunk:
            self._flush(t, output, chunk, cancel)

    def _flush(self, t, output, chunk, cancel):
        cancel.check()
        started = time.monotonic()
        self.rows(t.id, output, chunk)
        pause = len(chunk) / float(ROWS_PER_SECOND) - (time.monotonic() - started)
        if pause > 0:
            time.sleep(pause)

    def _publish(self, t, output, rows, scan_xuid, cancel, keep=True):
        stamped = [dict(r, scan_xuid=scan_xuid, source_url=t.url) for r in rows]
        self._send_rows(t, output, stamped, cancel)
        if keep:
            self.store.put_rows(t.key, output, stamped)
        t.published = True

    def _report(self, t, status, words=""):
        """The scan's own row on the analysers output, under a scan_xuid of its
        own: the app shows its words on the target's row. Not kept: a replay
        resends the analysers' stored status, never this."""
        row = dict(an.status_row(SCAN_ROW, status, _unpath(_redact(words, t.secrets), t, self.tmp_dir)),
                   scan_xuid=str(uuid.uuid4()), source_url=_redact(t.url, t.secrets))
        if status == an.OK:
            t.reported_ok = True
        try:
            self.rows(t.id, "analysers", [row])
        except Exception as e:  # the host is gone: nothing more to tell
            self.log("could not report the scan of %s as %s: %s" % (t.url, status, e), "warn")
        if status != an.SCANNING:
            t.scanning = False  # its result is out: from here a Run scan replaces the analysers

    def _report_failed(self, t, words):
        """A failed scan's row, unless this scan already said ok: what fails after
        its rows are out (the analysers, the store) is not the scan's (CC-108)."""
        if getattr(t, "reported_ok", False):
            self.log("the scan of %s ended well; what failed after it is not reported as a failed scan" % t.url, "warn")
            return
        self._report(t, an.FAILED, words)

    def _replay(self, t, outputs, cancel):
        sent = False
        for o in outputs:
            rows = self.store.get_rows(t.key, o)
            if rows is not None:
                self._send_rows(t, o, rows, cancel)
                sent = True
        t.published = t.published or sent
        return sent

    # --- one scan ---------------------------------------------------------

    def _scan(self, t, run_scan):
        cancel = t.cancel
        vulns_on = self._vulns_on()
        timeout = self._timeout()
        state = self.store.load(t.key) or {}
        state.pop("cut", None)  # saved with the scan's own state when it ends well
        work = tempfile.mkdtemp(prefix="scan-", dir=self.tmp_dir)
        try:
            self._scan_in(t, run_scan, cancel, vulns_on, timeout, state, work)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _scan_in(self, t, run_scan, cancel, vulns_on, timeout, state, work):
        published = t.published
        token = t.secrets.get("token", "")
        commit = ""
        if t.kind == policy.REPOSITORY:
            commit = scan.head(t.fetch, token, cancel)
        db = self.db.pinned()
        db_built = db.built(cancel) if vulns_on else ""
        vuln_status = (VULN_OFF if not vulns_on else VULN_MATCHED if db_built
                       else VULN_PREDATES if db.predates() else VULN_WAITING)
        t.waiting_on = db.folder if vuln_status == VULN_WAITING else None
        state["waiting_on"] = t.waiting_on  # kept with the scan: a restart rebuilds the mark (T2008)
        if vulns_on and not db_built:
            self.log("%s: %s is scanned without vulnerabilities" % (
                vulndb.PREDATES if db.predates() else "no shared vulnerability database yet", t.url), "warn")
        doc = extras = None
        # A repository at the same commit, unless Run scan; an uploaded document
        # always (its sha256 is in t.key): its Run scan is the re-match: no new conversion,
        # Grype reads the uploaded document again.
        if (t.kind == policy.SBOM or (t.kind == policy.REPOSITORY and not run_scan)) \
                and state.get("commit") == commit:
            doc, extras = self.store.get_sbom(t.key, commit or t.kind)
        base = ["packages", "relationships", "metadata"] + (["vulnerabilities"] if vulns_on else [])
        tree, subs = None, []
        # A scan stored before vuln_status (1.2.0) is matched again once, to say it.
        if doc is not None and not run_scan and state.get("db_built", "") == db_built \
                and state.get("vulns_on") == vulns_on and state.get("vuln_status") == vuln_status:
            # Keep: nothing changed since the last scan.
            if not t.published:
                self._replay(t, base, cancel)
            state["at"] = time.time()  # the schedule a restart keeps (T2005)
            self.store.save(t.key, state)
            self._report(t, an.OK, state.get("pyproject", ""))
            self._analysers(t, run_scan, commit, doc, None, state, cancel, work, published)
            return
        scan_xuid = str(uuid.uuid4())
        # An SPDX document's root is not one of its packages (T1930).
        root = scan.spdx_root(t.fetch) if t.kind == policy.SBOM else ""
        if doc is not None:
            scan_type = SCAN_REMATCH
            scan.drop_root(doc, root)  # a list kept before 1.2.3 still holds it
        else:
            scan_type = SCAN_FULL
            state.pop("pyproject", None)  # the words of the resolved packages, said again on a keep (CC-132)
            out = os.path.join(work, "syft.json")
            if t.kind == policy.REPOSITORY:
                tree = os.path.join(work, "tree")
                fetched = scan.clone(t.fetch, token, tree, commit, timeout, cancel)
                subs = fetched.get("submodules") or []
                if subs:
                    scan.add_tags(subs, cancel)
                doc = scan.syft_repository(tree, out, timeout, cancel)
                repo.trim(doc)
                if pyresolve.wanted(tree):
                    resolved, state["pyproject"] = pyresolve.resolve(tree, work, timeout, cancel,
                                                                     scan.syft_repository)
                    doc.setdefault("artifacts", []).extend(resolved)
                extras = repo.submodule_packages(subs) + repo.copied_packages(doc, tree, subs)
            elif t.kind == policy.SBOM:
                doc = scan.drop_root(scan.syft_convert(t.fetch, out, timeout, cancel), root)
                extras = []
            else:
                doc = scan.syft_image(t.fetch, t.address.get("registry_username", ""),
                                      t.secrets.get("registry_password", ""), out, timeout, cancel)
                extras = []
            doc = store.minimise(doc)
            if not self.store.put_sbom(t.key, commit or t.kind, doc, extras):
                self.log("the package list of %s is over 64 MB and is not kept: its next scan is a full one"
                         % t.url, "warn")
        vrows = []
        if vulns_on and db_built:
            if t.kind == policy.SBOM:
                sbom_file = t.fetch  # Grype reads the uploaded document itself (sbom:<path>)
            else:
                sbom_file = os.path.join(work, "sbom.json")
                with open(sbom_file, "w") as fh:
                    json.dump(doc, fh)
            gdoc = db.match(sbom_file, os.path.join(work, "grype.json"), timeout, cancel)
            dates, why = db.published(scan.vulnerability_ids(gdoc))
            self._dates_missing(db, t.url, why)
            vrows = [v for v in scan.vulnerability_rows(gdoc, dates) if not root or v["pkg_id"] != root]
        packages = scan.package_rows(doc, extras)
        rels = scan.relationship_rows(doc, {p["pkg_id"] for p in packages})
        meta = [{"url_type": METADATA_URL_TYPE.get(t.kind, t.kind), "scan_at": now_ms(),
                 "total_packages": len(packages), "total_rels": len(rels), "total_vulns": len(vrows),
                 "commit": commit, "scan_type": scan_type, "vuln_status": vuln_status}]
        if vuln_status != VULN_MATCHED:  # a count only from a match: an empty cell, never a clean 0
            del meta[0]["total_vulns"]
        cancel.check()
        self._publish(t, "packages", packages, scan_xuid, cancel)
        self._publish(t, "relationships", rels, scan_xuid, cancel)
        if vulns_on:
            self._publish(t, "vulnerabilities", vrows, scan_xuid, cancel)
        self._publish(t, "metadata", meta, scan_xuid, cancel)
        self._report(t, an.OK, state.get("pyproject", ""))
        state.update({"commit": commit, "db_built": db_built if vulns_on else "", "vulns_on": vulns_on,
                      "vuln_status": vuln_status,
                      "at": time.time(), "scan_xuid": scan_xuid})
        self.store.save(t.key, state)
        self.log("%s scanned (%s): %d packages, %d vulnerabilities" % (t.url, scan_type, len(packages),
                                                                        len(vrows)))
        self._analysers(t, run_scan, commit, doc, tree, state, cancel, work, published)

    # --- analysers --------------------------------------------------------

    def _analysers(self, t, run_scan, commit, doc, tree, state, cancel, work, published):
        wanted = an.wanted(t.address)
        st = state.setdefault("analysers", {})
        for a in an.ORDER:
            if a not in wanted:
                st[a] = {"outcome": an.OFF}
        if not wanted:
            self.store.save(t.key, state)
            return
        scan_xuid = state.get("scan_xuid") or str(uuid.uuid4())
        if t.kind != policy.REPOSITORY:
            rows = [an.status_row(a, an.SKIPPED, an.W_IMAGE) for a in wanted]
            self._publish(t, "analysers", rows, scan_xuid, cancel)
            return
        decisions = {a: an.plan(st.get(a), commit, run_scan, published) for a in wanted}
        if not any(d == "run" for d in decisions.values()):
            if any(d == "replay" for d in decisions.values()):
                self._replay(t, [o for a in wanted for o in an.OUTPUTS[a]] + ["analysers"], cancel)
            return
        status = {}
        for a in wanted:
            prev = st.get(a) or {}
            status[a] = an.status_row(a, an.QUEUED if decisions[a] == "run" else an.OK,
                                      prev.get("words", ""), prev.get("commit", ""),
                                      prev.get("rows_commit", ""), prev.get("rows_at", 0),
                                      prev.get("models", 0), prev.get("findings", 0), prev.get("packages", 0))
            if decisions[a] != "run" and prev.get("status"):
                status[a]["status"] = prev["status"]
        self._publish(t, "analysers", [status[a] for a in wanted], scan_xuid, cancel)
        if tree is None:
            tree = os.path.join(work, "tree")
            try:
                scan.clone(t.fetch, t.secrets.get("token", ""), tree, commit,
                           int(self.settings.get("timeout_sec", 600)), cancel)
            except (tools.ToolFailed, OSError) as e:
                # The scan itself ended well (its scan row says ok): the analysers that
                # were to run say why they could not, each on its own status row (T1906).
                self.log("source of %s for the analysers not fetched: %s" % (t.url, e), "error")
                why = _unpath(_redact("the source could not be fetched for this analyser: %s" % e, t.secrets),
                              t, self.tmp_dir)
                for a in wanted:
                    if decisions[a] == "run":
                        status[a].update(status=an.FAILED, words=an.cut(why))
                self._publish(t, "analysers", [status[a] for a in wanted], scan_xuid, cancel)
                return
        timeout = int(self.settings.get("analyser_timeout_sec", 600))
        for a in wanted:
            if decisions[a] != "run":
                continue
            prev = st.get(a) or {}
            row = self._run_one(t, a, commit, doc, tree, prev, cancel, work, timeout, scan_xuid)
            outcome = row.pop("_outcome")
            status[a] = row
            self._publish(t, "analysers", [status[x] for x in wanted], scan_xuid, cancel)
            st[a] = dict(prev, status=row["status"], words=row["words"], commit=row["commit"],
                         rows_commit=row["rows_commit"], rows_at=row["rows_at"], models=row["models"],
                         findings=row["findings"], packages=row["packages"],
                         outcome=outcome, at=time.time())
            self.store.save(t.key, state)

    def _run_one(self, t, a, commit, doc, tree, prev, cancel, work, timeout, scan_xuid):
        def keep(status, words, outcome):
            r = an.status_row(a, status, words, commit if outcome != an.FAILED else "",
                              prev.get("rows_commit", ""), prev.get("rows_at", 0),
                              prev.get("models", 0), prev.get("findings", 0), prev.get("packages", 0))
            r["_outcome"] = outcome
            return r
        if not os.path.exists(self._program(a)):
            return keep(an.SKIPPED, "not installed on this edge", an.COMPLETE)
        def failed(e):
            words = str(e)
            if not words.startswith(an.SHORT[a] + ":"):
                words = "%s: %s" % (an.SHORT[a], words)
            return keep(an.FAILED, _unpath(_redact(words, t.secrets), t, self.tmp_dir), an.FAILED)
        try:
            if a == an.ANSIBLE and not an.has_ansible(tree):
                return keep(an.SKIPPED, an.W_NO_PLAYBOOK, an.COMPLETE)
        except (ValueError, OSError) as e:
            return failed(e)
        packages = []
        if a == an.PYTHON_USAGE:
            if doc is None:
                return keep(an.SKIPPED, an.W_NO_SBOM, an.FAILED)
            packages = an.pypi_packages(doc)
            if not packages:
                return keep(an.SKIPPED, an.W_NO_PYTHON, an.COMPLETE)
        awork = os.path.join(work, a)
        copy_of = os.path.join(awork, "tree")
        try:
            # The copy is the analyser's own: a failure to make it is that analyser's failed row.
            shutil.copytree(tree, copy_of, symlinks=True, ignore=shutil.ignore_patterns(".git"))
            job = an.Job(copy_of, awork, self.cache_dir, timeout, cancel, self.memory_mb, self.cpus,
                         self.log, packages, self.collections)
            res = an.RUN[a](job)
        except tools.Stopped:
            raise
        except (ValueError, tools.ToolFailed, OSError) as e:
            return failed(e)
        finally:
            shutil.rmtree(copy_of, ignore_errors=True)
        cancel.check()
        for out in an.OUTPUTS[a]:
            self._publish(t, out, res.outputs.get(out, []), scan_xuid, cancel)
        r = an.status_row(a, an.OK, res.words, commit, commit, now_ms(), res.models, res.findings, res.packages)
        r["_outcome"] = an.INCOMPLETE if res.incomplete() else an.COMPLETE
        return r

    @staticmethod
    def _program(a):
        return {an.AI_MODELS: tools.AIBOMGEN, an.PYTHON_USAGE: tools.tool("augmentor", "sbom-augmentor.jar"),
                an.ANSIBLE: tools.tool("scansible", "otdots_scansible.py")}[a]
