"""The three analysers a repository target may turn on (the built-in Syft
connection's, kept): AI models (AIBoMGen, Hugging Face), Python usage (the
SBOM-Augmentor, PyPI) and Ansible (scansible). Each runs on the commit Syft
scanned, on a fresh copy of that commit, and gives rows for its own outputs
plus one status row."""

import gzip
import json
import os
import re
import shutil
import time
import urllib.request
import posixpath
from urllib.parse import quote, unquote, urlparse

from . import tools

AI_MODELS = "ai-models"
PYTHON_USAGE = "python-usage"
ANSIBLE = "ansible"
ORDER = [AI_MODELS, PYTHON_USAGE, ANSIBLE]
SETTING = {AI_MODELS: "ai_models", PYTHON_USAGE: "python_usage", ANSIBLE: "ansible"}
SHORT = {AI_MODELS: "AI models", PYTHON_USAGE: "Python usage", ANSIBLE: "Ansible"}

OK, SKIPPED, FAILED, QUEUED, OFF = "ok", "skipped", "failed", "queued", "off"
SCANNING, CANCELLED = "scanning", "cancelled"  # the scan row's alone (1.2.14)
COMPLETE, INCOMPLETE = "complete", "incomplete"
INCOMPLETE_RETRY = 24 * 3600

W_NO_SBOM = "Syft's package list for this commit was not kept"
W_NO_PYTHON = "Syft found no Python packages"
W_NO_PLAYBOOK = "no playbook or role"
W_NO_RESULTS = "no results yet"
W_STOPPED = "not run: the connection was stopped"
W_REPLACED = "not run: a newer scan replaced it"
W_CHANGED = "not run: the target was deleted or changed"
W_IMAGE = "runs on repository targets only"

MAX_AI_MODELS = 1000
MAX_ROWS = 100000
MAX_FIELD = 4096
MAX_AIBOM = 256 << 10
MAX_LIST = 1000
SEVERITIES = {"critical", "high", "medium", "low", "unknown"}

AIBOM_SUFFIX = ".aibom.cdx.json"

ADVISORY_URL = "https://security-tracker.debian.org/tracker/data/json"
ADVISORY_FRESH = 24 * 3600
ADVISORY_KEEP = 7 * 24 * 3600
ADVISORY_RETRY = 3600
ADVISORY_MAX = 256 << 20


def cut(s):
    s = "" if s is None else str(s)
    b = s.encode("utf-8")
    if len(b) <= MAX_FIELD:
        return s
    ell = "…".encode("utf-8")
    return b[:MAX_FIELD - len(ell)].decode("utf-8", "ignore") + "…"


def cap(lst):
    return lst[:MAX_LIST]


def wanted(address):
    """The analysers a target has turned on, in the catalogue's order."""
    return [a for a in ORDER if address.get(SETTING[a])]


def plan(state, commit, run_scan, published, now=None):
    """run, replay or nothing: the built-in's table. state is the analyser's
    stored outcome on this target ({outcome, commit, at}) or None."""
    now = now or time.time()
    if run_scan or not state or state.get("outcome") in (OFF, FAILED) or not commit or state.get("commit") != commit:
        return "run"
    if state.get("outcome") == INCOMPLETE and now - state.get("at", 0) > INCOMPLETE_RETRY:
        return "run"
    return "nothing" if published else "replay"


def status_row(analyser, status, words="", commit="", rows_commit="", rows_at=0, models=0, findings=0, packages=0):
    return {"analyser": analyser, "status": status, "words": cut(words), "commit": commit,
            "rows_commit": rows_commit, "rows_at": int(rows_at), "models": models,
            "findings": findings, "packages": packages}


class Result:
    def __init__(self):
        self.outputs = {}  # output name -> rows
        self.looked = 0
        self.failed = 0
        self.errors = []
        self.words = ""
        self.models = self.findings = self.packages = 0

    def incomplete(self):
        return self.failed > 0 or bool(self.errors)


def jvm(memory_mb, cpus, tmp):
    heap = "%dm" % max(256, memory_mb * 60 // 100)
    flags = ["-Djava.io.tmpdir=" + tmp, "-XX:-UseContainerSupport",
             "-XX:ActiveProcessorCount=%d" % max(1, cpus), "-XX:+UseSerialGC",
             "-XX:ReservedCodeCacheSize=64m", "-XX:CompressedClassSpaceSize=128m",
             "-XX:MaxMetaspaceSize=256m", "-Xss1m", "-XX:-UsePerfData"]
    return heap, flags


JVM_ENV = {"MALLOC_ARENA_MAX": "2"}


# --- AI models --------------------------------------------------------------

_LOOKUP = re.compile(r"^  ([✓✗⚠]) (\S+)(?: → (.*))?$")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def model_lookups(stdout):
    looked = failed = 0
    for line in _ANSI.sub("", stdout.decode("utf-8", "replace")).splitlines():
        m = _LOOKUP.match(line.rstrip("\r"))
        if not m:
            continue
        looked += 1
        mark, reason = m.group(1), (m.group(3) or "")
        if mark == "⚠" or (mark == "✗" and not reason.startswith("not found")):
            failed += 1
    return looked, failed


def _model_id(c):
    p = c.get("purl") or c.get("bom-ref") or ""
    i = p.rfind("@")
    if i > 0:
        p = p[:i]
    return p or "pkg:huggingface/" + c.get("name", "")


def _licences(c):
    out = []
    for l in c.get("licenses") or []:
        lic = l.get("license") or {}
        v = lic.get("id") or lic.get("name") or l.get("expression")
        if v:
            out.append(v)
    return ", ".join(out)


_PRIVATE_KEYS = {"authors", "author", "contact", "contacts", "email", "emails"}


def minimise_aibom(doc):
    def walk(v):
        if isinstance(v, dict):
            out = {}
            for k, x in v.items():
                if k in _PRIVATE_KEYS:
                    continue
                if k == "properties" and isinstance(x, list):
                    x = [p for p in x if not (isinstance(p, dict) and any(
                        w in str(p.get("name", "")).lower() for w in ("email", "author", "contact")))]
                out[k] = walk(x)
            return out
        if isinstance(v, list):
            return [walk(x) for x in v]
        return v
    return json.dumps(walk(doc), separators=(",", ":"), sort_keys=True)


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_SEV_MAP = {"critical": "critical", "unsafe": "critical", "high": "high", "suspicious": "high",
            "medium": "medium", "caution": "medium", "low": "low"}


def _file_of(link):
    try:
        path = urlparse(link or "").path
    except ValueError:
        return ""
    if not path:
        return ""
    parts = path.lstrip("/").split("/blob/", 1)
    if len(parts) == 2 and "/" in parts[1]:
        return parts[1].split("/", 1)[1]
    return posixpath.basename(path.rstrip("/")) or "/"


def _split_sentence(s):
    s = (s or "").strip()
    i = s.find(". ")
    if i > 0:
        return s[:i + 1], s[i + 2:].strip()
    return s, ""


HASHES_KEY = "metadata.component.hashes"
WEIGHT_FILES_PROPERTY = "huggingface:weight-files"


def hashes_missing_why(c):
    """Why a model's AI BOM has no hash (CC-133): its digests come from Hugging Face's file list, which the patched
    AIBoMGen counts in huggingface:weight-files when it read it; huggingface:revision shows Hugging Face answered."""
    props = {p.get("name"): p.get("value") for p in c.get("properties") or [] if isinstance(p, dict)}
    if WEIGHT_FILES_PROPERTY in props:
        return "no weight file in Hugging Face's file list"
    if not props.get(REVISION_PROPERTY):
        return "Hugging Face not reached: the digests come from its file list"
    return "Hugging Face's file list not read"


def ai_model_rows(bom, completeness):
    doc = json.loads(bom)
    c = (doc.get("metadata") or {}).get("component") or {}
    if not c.get("name"):
        raise ValueError("the AI BOM names no model")
    params = (c.get("modelCard") or {}).get("modelParameters") or {}
    names = {d.get("bom-ref"): d.get("name") for d in doc.get("components") or []}
    datasets = []
    for d in params.get("datasets") or []:
        ref = d.get("ref", "")
        n = names.get(ref) or ref
        if n:
            datasets.append(cut(n))
    found = set()
    for o in (c.get("evidence") or {}).get("occurrences") or []:
        where = o.get("location", "")
        if o.get("line"):
            where = "%s:%d" % (where, o["line"])
        if where:
            found.add(cut(where))
    missing, score = [], 0.0
    if completeness:
        cr = json.loads(completeness)
        score = float(cr.get("score") or 0)
        if not 0 <= score <= 1:
            raise ValueError("completeness %s" % score)
        for m in (cr.get("missingRequired") or []) + (cr.get("missingOptional") or []):
            m = m[4:] if m.startswith("BOM.") else m
            if m == HASHES_KEY:
                m += " (%s)" % hashes_missing_why(c)
            missing.append(cut(m))
    else:
        missing.append("completeness (not scored)")
    ai_bom = minimise_aibom(doc)
    if len(ai_bom.encode()) > MAX_AIBOM:
        ai_bom = ""
        missing.append("ai_bom (over 256 KB, not kept)")
    row = {"model_id": cut(_model_id(c)), "name": cut(c.get("name")), "revision": cut(c.get("version")),
           "licence": cut(_licences(c)), "task": cut(params.get("task")),
           "datasets": json.dumps(cap(datasets)), "completeness": score,
           "missing": json.dumps(cap(missing)), "found_in": json.dumps(cap(sorted(found))), "ai_bom": ai_bom}
    findings = []
    for v in doc.get("vulnerabilities") or []:
        sev, scanners = "unknown", []
        for r in v.get("ratings") or []:
            s = _SEV_MAP.get(str(r.get("severity", "")).lower())
            if s and _SEV_RANK[s] > _SEV_RANK.get(sev, 0):
                sev = s
            n = (r.get("source") or {}).get("name")
            if n and n not in scanners:
                scanners.append(n)
        src = v.get("source") or {}
        if not scanners and src.get("name"):
            scanners.append(src["name"])
        title, detail = _split_sentence(v.get("description"))
        findings.append({"kind": "model-file", "id": cut(v.get("id") or v.get("bom-ref")), "severity": sev,
                         "subject": row["name"], "location": cut(_file_of(src.get("url"))),
                         "title": cut(title), "detail": cut(detail), "scanner": cut(", ".join(scanners)),
                         "link": cut(src.get("url"))})
    return row, findings


REVISION_PROPERTY = "huggingface:revision"


def revision_not_hash(bom):
    """AIBoMGen writes Hugging Face's sha, the repository's commit id and no digest of any file, as a SHA-1 hash on
    the model and each dataset; move it to the property huggingface:revision (CC-131). Returns the rewritten bytes,
    or None when nothing moved or the file is not a JSON object with an object metadata and a list of components."""
    try:
        doc = json.loads(bom)
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    meta, rest = doc.get("metadata") or {}, doc.get("components") or []
    if not isinstance(meta, dict) or not isinstance(rest, list):
        return None
    comps = [meta.get("component")] + rest
    moved = False
    for c in comps:
        if not isinstance(c, dict) or not isinstance(c.get("hashes"), list):
            continue
        sha1 = [h for h in c["hashes"] if isinstance(h, dict) and h.get("alg") == "SHA-1"]
        if not sha1:
            continue
        moved = True
        keep = [h for h in c["hashes"] if h not in sha1]
        if keep:
            c["hashes"] = keep
        else:
            del c["hashes"]
        revision = next((h["content"] for h in sha1 if h.get("content")), "")
        props = c.get("properties")
        if not isinstance(props, list):
            props = []
        if revision and not any(isinstance(p, dict) and p.get("name") == REVISION_PROPERTY for p in props):
            c["properties"] = props + [{"name": REVISION_PROPERTY, "value": revision}]
    return json.dumps(doc).encode() if moved else None


def run_ai_models(job):
    out = os.path.join(job.work, "out")
    os.makedirs(out, exist_ok=True)
    try:
        stdout, _ = tools.run([tools.AIBOMGEN, "scan", job.tree, "-o", out, "--no-input"],
                              job.timeout_left(), job.cancel, cwd=out, what="aibomgen-cli scan")
    except tools.ToolFailed as e:
        raise ValueError("AI models: aibomgen-cli scan failed (%s)" % e)
    res = Result()
    res.looked, res.failed = model_lookups(stdout)
    files = []
    for root, _d, fs in os.walk(out):
        files += [os.path.join(root, f) for f in fs if f.endswith(AIBOM_SUFFIX)]
    models, findings = [], []
    for f in sorted(files):
        if len(models) >= MAX_AI_MODELS:
            break
        try:
            with open(f, "rb") as fh:
                bom = fh.read()
        except OSError:
            res.errors.append(os.path.basename(f) + ": could not be read")
            continue
        fixed = revision_not_hash(bom)
        if fixed is not None:
            try:
                with open(f, "wb") as fh:
                    fh.write(fixed)
            except OSError:
                res.errors.append(os.path.basename(f) + ": could not be rewritten")
                continue
            bom = fixed
        try:
            compl, _ = tools.run([tools.AIBOMGEN, "completeness", f, "--json"], min(120, job.timeout_left()),
                                 job.cancel, cwd=out, what="aibomgen-cli completeness")
        except tools.ToolFailed:
            compl = b""
        try:
            row, fnd = ai_model_rows(bom, compl)
        except (ValueError, TypeError, AttributeError) as e:
            res.errors.append(os.path.basename(f) + ": " + str(e))
            continue
        models.append(row)
        findings += fnd
    res.outputs = {"ai-models": models, "ai-findings": findings[:MAX_ROWS]}
    res.errors = cap(res.errors)
    res.models, res.findings = len(models), len(findings[:MAX_ROWS])
    res.words = "looked up on Hugging Face for %d of %d models" % (res.looked - res.failed, res.looked)
    return res


# --- Python usage -----------------------------------------------------------

_SEP = re.compile(r"[-_.]+")


def _norm(name):
    return _SEP.sub("-", name.lower())


def pypi_packages(syft_doc):
    seen, out = set(), []
    for a in syft_doc.get("artifacts") or []:
        purl = a.get("purl") or ""
        if not purl.startswith("pkg:pypi/") or not a.get("name"):
            continue
        k = _norm(a["name"]) + "@" + a.get("version", "")
        if k in seen:
            continue
        seen.add(k)
        out.append({"name": a["name"], "version": a.get("version", ""), "purl": purl})
    out.sort(key=lambda p: (p["name"], p["version"]))
    if len(out) > MAX_ROWS:
        raise ValueError("Syft found %d Python packages, more than %d" % (len(out), MAX_ROWS))
    return out


def augmentor_input(pkgs):
    comps = []
    for i, p in enumerate(pkgs):
        comps.append({"bom-ref": "otdots-pkg-%d" % i, "type": "library", "name": p["name"],
                      "version": p["version"], "purl": p["purl"],
                      "externalReferences": [{"type": "distribution",
                                              "url": "https://pypi.org/project/%s/%s/" % (quote(p["name"], safe=""), quote(p["version"], safe=""))}]})
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
                       "metadata": {"component": {"type": "application", "name": "repository", "bom-ref": "root"}},
                       "components": comps, "dependencies": []})


_AUG_LINE = re.compile(r"^(LOOKUP-FAILED|SKIPPED-LARGE) (\S+)")
STDLIB_DESCRIPTION = "Part of the Python standard library"


def usage_rows(pkgs, doc, stderr):
    d = json.loads(doc)
    failed_names, large_names = set(), set()
    for line in stderr.decode("utf-8", "replace").splitlines():
        m = _AUG_LINE.match(line.strip())
        if m:
            (large_names if m.group(1) == "SKIPPED-LARGE" else failed_names).add(_norm(unquote(m.group(2))))
    inputs = set()
    for i, p in enumerate(pkgs):
        inputs.add("otdots-pkg-%d" % i)
        if p["purl"]:
            inputs.add(p["purl"])
    kept, stdlib = set(), {}
    for c in d.get("components") or []:
        ref, purl = c.get("bom-ref", ""), c.get("purl", "")
        if ref in inputs or (purl and purl in inputs):
            kept.add(ref)
            if purl:
                kept.add(purl)
            continue
        if c.get("description") == STDLIB_DESCRIPTION and c.get("name"):
            stdlib[c["name"]] = {"package_id": "python-stdlib:" + cut(c["name"]), "name": cut(c["name"]),
                                 "version": cut(c.get("version")), "usage": "stdlib", "words": ""}
    rows = []
    for i, p in enumerate(pkgs):
        r = {"package_id": cut(p["purl"]), "name": cut(p["name"]), "version": cut(p["version"]), "words": ""}
        if _norm(p["name"]) in large_names:
            r["usage"], r["words"] = "not-checked", "wheel over 256 MB, not checked"
        elif "otdots-pkg-%d" % i in kept or (p["purl"] and p["purl"] in kept):
            r["usage"] = "used"
        else:
            r["usage"] = "unused"
        rows.append(r)
    rows += [stdlib[n] for n in sorted(stdlib)]
    failed = sum(1 for p in pkgs if _norm(p["name"]) in failed_names)
    return rows, len(pkgs), failed


def run_python_usage(job):
    res = Result()
    if not job.packages:
        res.words = "module names looked up on PyPI for 0 of 0 packages"
        return res
    out, tmp = os.path.join(job.work, "out"), os.path.join(job.work, "tmp")
    os.makedirs(out, exist_ok=True)
    os.makedirs(tmp, exist_ok=True)
    in_file, out_file = os.path.join(out, "in.cdx.json"), os.path.join(out, "augmented.cdx.json")
    with open(in_file, "w") as fh:
        fh.write(augmentor_input(job.packages))
    heap, flags = jvm(job.memory_mb, job.cpus, tmp)
    home = tools.tool("augmentor")
    args = [tools.JAVA, "-Xmx" + heap] + flags + ["-jar", os.path.join(home, "sbom-augmentor.jar"), job.tree,
                                                 "--sbom", in_file, "-o", out_file, "--include_standard_library"]
    env = dict(JVM_ENV, AUGMENTOR_HOME=home)
    try:
        _, stderr = tools.run(args, job.timeout_left(), job.cancel, cwd=out, env=env, what="the SBOM-Augmentor")
    except tools.ToolFailed as e:
        raise ValueError("Python usage: the SBOM-Augmentor failed (%s)" % e)
    try:
        with open(out_file, "rb") as fh:
            doc = fh.read()
    except OSError:
        raise ValueError("the SBOM-Augmentor wrote no SBOM")
    rows, res.looked, res.failed = usage_rows(job.packages, doc, stderr)
    res.outputs = {"python-usage": rows}
    res.packages = len(rows)
    res.words = "module names looked up on PyPI for %d of %d packages" % (res.looked - res.failed, res.looked)
    return res


# --- Ansible ----------------------------------------------------------------

def _ansible_name(path):
    base = os.path.basename(path).lower()
    parent = os.path.basename(os.path.dirname(path)).lower()
    yml = base.endswith((".yml", ".yaml"))
    stem = base[:-4] if base.endswith(".yml") else base[:-5] if base.endswith(".yaml") else base
    if base in ("ansible.cfg", "galaxy.yml", "galaxy.yaml"):
        return True
    if yml and (stem == "site" or stem.startswith("playbook")):
        return True
    if yml and parent == "playbooks":
        return True
    return yml and stem == "main" and parent in ("tasks", "meta")


def has_ansible(tree):
    """The built-in's test: ansible.cfg or galaxy.yml anywhere, site.yml or
    playbook*.yml, a YAML file in playbooks/, or tasks/main.yml or meta/main.yml."""
    for root, _dirs, files in os.walk(tree):
        for f in files:
            if _ansible_name(os.path.join(root, f)):
                return True
    return False


def iac_result(doc):
    d = json.loads(doc)
    res = Result()
    res.looked, res.failed = int(d.get("lookups") or 0), int(d.get("failed_lookups") or 0)
    findings, deps = [], []
    for f in d.get("findings") or []:
        if f.get("kind") not in ("iac-weakness", "iac-dependency-vuln"):
            raise ValueError("the Ansible analyser made a finding of kind %r" % f.get("kind"))
        sev = f.get("severity") if f.get("severity") in SEVERITIES else "unknown"
        findings.append({"kind": f["kind"], "id": cut(f.get("id")), "severity": sev,
                         "subject": cut(f.get("subject")), "location": cut(f.get("location")),
                         "title": cut(f.get("title")), "detail": cut(f.get("detail")),
                         "scanner": cut(f.get("scanner")), "link": cut(f.get("link"))})
    for dep in d.get("dependencies") or []:
        where = cap(sorted(cut(w) for w in dep.get("where") or []))
        deps.append({"module": cut(dep.get("module")), "depends_on": cut(dep.get("depends_on")),
                     "kind": cut(dep.get("kind")), "where": json.dumps(where)})
    res.errors = cap([cut(e) for e in d.get("errors") or []])
    res.outputs = {"ansible": deps[:MAX_ROWS], "ansible-findings": findings[:MAX_ROWS]}
    res.findings, res.packages = len(res.outputs["ansible-findings"]), len(res.outputs["ansible"])
    res.words = "%d playbooks or roles checked; advisories looked up for %d of %d dependencies" % (
        int(d.get("entrypoints") or 0), res.looked - res.failed, res.looked)
    if res.errors:
        res.words += "; %d could not be checked" % len(res.errors)
    return res


def advisory_copy(cache, log):
    """The connection's copy of Debian's advisory file: fetched when over a
    day old (at most once an hour after a failure), used up to a week old."""
    p = os.path.join(cache, "debian_advisories.json")
    stamp = p + ".tried"
    age = time.time() - os.path.getmtime(p) if os.path.exists(p) else None
    tried = time.time() - os.path.getmtime(stamp) if os.path.exists(stamp) else None
    if (age is None or age > ADVISORY_FRESH) and (tried is None or tried > ADVISORY_RETRY):
        open(stamp, "w").close()
        tmp = p + ".part"
        try:
            req = urllib.request.Request(ADVISORY_URL, headers={"User-Agent": "otdots-sbom-connector"})
            with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as fh:
                n = 0
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    n += len(chunk)
                    if n > ADVISORY_MAX:
                        raise ValueError("over 256 MB")
                    fh.write(chunk)
            with open(tmp, "rb") as fh:
                first = fh.read(1)
            if first != b"{":
                raise ValueError("not a JSON object")
            os.replace(tmp, p)
            age = 0
        except Exception as e:  # kept: the older copy, if any
            log("could not refresh Debian's advisory file (%s)" % e, "warn")
            try:
                os.remove(tmp)
            except OSError:
                pass
    if age is None or age > ADVISORY_KEEP:
        return None
    return p


def run_ansible(job):
    out, tmp, work = (os.path.join(job.work, d) for d in ("out", "tmp", "work"))
    for d in (out, tmp, work):
        os.makedirs(d, exist_ok=True)
    doc = os.path.join(out, "scansible.json")
    heap, flags = jvm(job.memory_mb, job.cpus, tmp)
    home = tools.tool("scansible")
    args = [tools.PYTHON, os.path.join(home, "otdots_scansible.py"), "--tree", job.tree, "--out", doc,
            "--home", home, "--work", work, "--java", tools.JAVA, "--java-heap", heap,
            "--graph-memory", str(job.memory_mb << 20), "--threads", str(max(1, job.cpus)),
            "--collections", job.collections.wait(job.cancel, job.timeout_left())]
    args += ["--java-opt=" + f for f in flags]
    adv = advisory_copy(job.cache, job.log)
    if adv:
        args += ["--advisories", adv]
    try:
        tools.run(args, job.timeout_left(), job.cancel, cwd=out, env=JVM_ENV, what="scansible")
    except tools.ToolFailed as e:
        raise ValueError("Ansible: scansible failed (%s)" % e)
    try:
        with open(doc, "rb") as fh:
            return iac_result(fh.read())
    except OSError:
        raise ValueError("scansible wrote no result")


RUN = {AI_MODELS: run_ai_models, PYTHON_USAGE: run_python_usage, ANSIBLE: run_ansible}
OUTPUTS = {AI_MODELS: ["ai-models", "ai-findings"], PYTHON_USAGE: ["python-usage"],
           ANSIBLE: ["ansible", "ansible-findings"]}


class Job:
    def __init__(self, tree, work, cache, timeout, cancel, memory_mb, cpus, log, packages=None,
                 collections=None):
        self.tree, self.work, self.cache = tree, work, cache
        self.collections = collections
        self.deadline = time.monotonic() + timeout
        self.cancel, self.memory_mb, self.cpus, self.log = cancel, memory_mb, cpus, log
        self.packages = packages or []

    def timeout_left(self):
        return max(1, int(self.deadline - time.monotonic()))
