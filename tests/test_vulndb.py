"""The shared vulnerability database (src/sbom/vulndb.py, OtDots CUSTOM-19)
against a stand-in grype that answers db status and db update as Grype 0.116
does: the updater fills OTCONN_SHARED_STAGING; a scan reads the edge's
read-only copy at OTCONN_SHARED_DIR."""

import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from sbom import scan, tools, vulndb  # noqa: E402

FAKE = r'''#!/usr/bin/env python3
import json, os, sys
cache = os.environ["GRYPE_DB_CACHE_DIR"]
fake = os.environ["FAKE_GRYPE"]
db = os.path.join(cache, "6", "vulnerability.db")
def read(p):
    try:
        return open(p).read().strip()
    except OSError:
        return ""
with open(os.path.join(fake, "calls"), "a") as fh:
    fh.write(" ".join(sys.argv[1:3]) + " " + cache + "\n")
cmd = sys.argv[1:3]
if cmd == ["db", "status"]:
    b = read(db)
    print(json.dumps({"built": b, "valid": bool(b) and b != "broken"}))
elif cmd == ["db", "update"]:
    if os.path.exists(os.path.join(fake, "offline")):
        sys.stderr.write("unable to update vulnerability database: dial tcp: no route to host\n")
        sys.exit(1)
    os.makedirs(os.path.dirname(db), exist_ok=True)
    open(db, "w").write(read(os.path.join(fake, "remote")))
elif sys.argv[1].startswith("sbom:"):
    out = sys.argv[sys.argv.index("-o") + 1][len("json="):]
    json.dump({"matches": json.loads(read(os.path.join(fake, "matches")) or "[]"), "db": read(db)}, open(out, "w"))
'''

BUILT = "2026-12-14T06:00:00Z"


class VulnDBTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="vulndb-test-")
        self.fake = os.path.join(self.dir, "fake")
        os.makedirs(self.fake)
        self.grype = os.path.join(self.fake, "grype")
        with open(self.grype, "w") as fh:
            fh.write(FAKE)
        os.chmod(self.grype, 0o755)
        os.environ["FAKE_GRYPE"] = self.fake
        self.staging = os.path.join(self.dir, "staging")
        os.makedirs(self.staging)
        self.remote(BUILT)

    def tearDown(self):
        for d, _, files in os.walk(self.dir):
            os.chmod(d, 0o755)
        shutil.rmtree(self.dir, ignore_errors=True)

    def remote(self, built):
        with open(os.path.join(self.fake, "remote"), "w") as fh:
            fh.write(built)

    def updater(self, staging):
        env = {"PATH": "/usr/bin:/bin", "FAKE_GRYPE": self.fake, "PYTHONPATH": os.path.join(ROOT, "src")}
        if staging is not None:
            env["OTCONN_SHARED_STAGING"] = staging
        code = "import sys; from sbom import vulndb; sys.exit(vulndb.main(%r))" % self.grype
        return subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)

    def edge_copy(self):
        """What the edge makes of staging: gen-1 read-only, `current` its link."""
        shared = os.path.join(self.dir, "connector_shared")
        os.makedirs(shared)
        gen = os.path.join(shared, "gen-1")
        os.rename(self.staging, gen)
        os.symlink("gen-1", os.path.join(shared, "current"))
        for d, _, files in os.walk(gen, topdown=False):
            for f in files:
                os.chmod(os.path.join(d, f), 0o444)
            os.chmod(d, 0o555)
        return os.path.join(shared, "current")

    def test_the_updater_fills_staging_and_nothing_else(self):
        r = self.updater(self.staging)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("built " + BUILT, r.stdout)
        self.assertEqual(os.listdir(self.staging), ["6"])
        with open(os.path.join(self.fake, "calls")) as fh:
            self.assertTrue(all(l.split()[-1] == self.staging for l in fh))

    def test_a_failed_download_fails_the_run_in_words(self):
        open(os.path.join(self.fake, "offline"), "w").close()
        r = self.updater(self.staging)
        self.assertEqual(r.returncode, 1)
        self.assertIn("no route to host", r.stderr)

    def test_an_invalid_download_fails_the_run(self):
        self.remote("broken")
        r = self.updater(self.staging)
        self.assertEqual(r.returncode, 1)
        self.assertIn("not valid", r.stderr)

    def test_the_updater_runs_only_with_a_staging_folder(self):
        r = self.updater(None)
        self.assertEqual(r.returncode, 2)
        self.assertIn("OTCONN_SHARED_STAGING", r.stderr)

    def test_a_scan_reads_the_edge_copy_without_writing(self):
        self.assertEqual(self.updater(self.staging).returncode, 0)
        db = vulndb.SharedDB(self.edge_copy(), grype=self.grype)
        self.assertFalse(db.predates())
        self.assertEqual(db.built(), BUILT)
        out = os.path.join(self.dir, "work", "grype.json")
        os.makedirs(os.path.dirname(out))
        sbom = os.path.join(self.dir, "work", "sbom.json")
        with open(sbom, "w") as fh:
            json.dump({}, fh)
        self.assertEqual(db.match(sbom, out, 60, tools.Cancel())["db"], BUILT)
        mode = os.stat(os.path.join(db.folder, "6", "vulnerability.db")).st_mode
        self.assertFalse(mode & stat.S_IWUSR)

    def test_no_copy_yet_or_an_edge_that_predates_shared_data(self):
        waiting = vulndb.SharedDB(os.path.join(self.dir, "connector_shared", "current"), grype=self.grype)
        self.assertFalse(waiting.predates())
        self.assertEqual(waiting.built(), "")
        old_edge = vulndb.SharedDB(os.environ.get("NO_SUCH_VARIABLE", ""), grype=self.grype)
        self.assertTrue(old_edge.predates())
        self.assertEqual(old_edge.built(), "")
        self.assertIn("predates shared data", vulndb.PREDATES)

    # The date and size told to the SBOM app's Feeds page.

    def real_db(self, folder, rows):
        """A SQLite file with the one table the count reads, in folder."""
        os.makedirs(os.path.join(folder, "6"))
        con = sqlite3.connect(os.path.join(folder, "6", "vulnerability.db"))
        con.execute("CREATE TABLE vulnerability_handles (id INTEGER PRIMARY KEY, name TEXT)")
        con.executemany("INSERT INTO vulnerability_handles (name) VALUES (?)", [("CVE-%d" % i,) for i in range(rows)])
        con.commit()
        con.close()

    def grype_says(self, answer):
        """A grype whose db status prints answer, whatever the copy."""
        path = os.path.join(self.fake, "grype-says")
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\nprintf '%%s' '%s'\n" % answer)
        os.chmod(path, 0o755)
        return path

    def shared_with(self, gen, rows):
        shared = os.path.join(self.dir, "connector_shared")
        self.real_db(os.path.join(shared, gen), rows)
        link = os.path.join(shared, "current")
        if os.path.lexists(link):
            os.remove(link)
        os.symlink(gen, link)
        return link

    def test_status_gives_the_build_time_and_the_counted_records(self):
        grype = self.grype_says(json.dumps({"built": BUILT, "valid": True}))
        db = vulndb.SharedDB(self.shared_with("gen-1", 3), grype=grype)
        self.assertEqual(db.status(), {"built": BUILT, "rows": 3, "reason": ""})

    def test_status_says_why_there_is_none(self):
        self.assertEqual(vulndb.SharedDB("", grype=self.grype).status(),
                         {"built": "", "rows": None, "reason": vulndb.PREDATES})
        waiting = vulndb.SharedDB(os.path.join(self.dir, "connector_shared", "current"), grype=self.grype)
        self.assertEqual(waiting.status(), {"built": "", "rows": None, "reason": vulndb.NO_COPY})
        link = self.shared_with("gen-1", 1)
        real = os.path.realpath(link)
        rejected = self.grype_says(json.dumps({"built": BUILT, "valid": False, "error": "bad checksum in %s/6" % real}))
        got = vulndb.SharedDB(link, grype=rejected).status()
        self.assertEqual((got["built"], got["rows"]), ("", None))
        self.assertEqual(got["reason"], "Grype does not accept this copy: bad checksum in the copy/6")
        self.assertEqual(vulndb.SharedDB(link, grype=self.grype_says("no")).status()["reason"],
                         "grype db status gave an answer that is not JSON")

    def test_status_keeps_the_date_of_a_copy_it_cannot_count(self):
        self.assertEqual(self.updater(self.staging).returncode, 0)  # the stand-in's db is no SQLite file
        got = vulndb.SharedDB(self.edge_copy(), grype=self.grype).status()
        self.assertEqual((got["built"], got["rows"]), (BUILT, None))
        self.assertIn("its records could not be counted: ", got["reason"])
        self.assertNotIn(self.dir, got["reason"])

    def test_the_status_is_told_at_the_start_and_for_a_new_copy_only(self):
        from sbom import connector
        grype = self.grype_says(json.dumps({"built": BUILT, "valid": True}))
        link = os.path.join(self.dir, "connector_shared", "current")
        c = connector.SbomConnector()
        c.db, sent, asked = vulndb.SharedDB(link, grype=grype), [], []
        c.values = sent.extend
        status = c.db.status
        c.db.status = lambda cancel=None: asked.append(1) or status(cancel)
        real_wait, steps = c.lock.wait, iter([
            lambda: None,                          # still waiting for a first copy: nothing more to say
            lambda: self.shared_with("gen-1", 2),  # the first download landed
            lambda: None,                          # the same copy
            lambda: self.shared_with("gen-2", 5),  # the edge swapped in a newer one
            lambda: setattr(c, "stopping", True)])
        c.lock.wait = lambda timeout=None: next(steps)()
        c._report_db()
        c.lock.wait = real_wait
        self.assertEqual([json.loads(i["value"])["rows"] for i in sent], [None, 2, 5])
        self.assertEqual(json.loads(sent[0]["value"])["reason"], vulndb.NO_COPY)
        self.assertEqual({json.dumps(i["address"]) for i in sent}, {'{"name": "vulnerability-database"}'})
        self.assertEqual(len(asked), 3)  # counted once per copy
        # A tag bound later reads what was last told; another address has none.
        self.assertEqual(c.read({"addresses": [connector.DB_ADDRESS, {"name": "other"}]}), {"values": [sent[-1]]})
        self.assertEqual(connector.SbomConnector().read({"addresses": [connector.DB_ADDRESS]}), {"values": []})

    def told(self, status, steps):
        """What _report_db told with this status(), and how often it asked;
        steps run one at each wait, the clock being the last one's answer."""
        from unittest import mock
        from sbom import connector
        c, sent, asked, clock = connector.SbomConnector(), [], [], [0.0]
        c.db = vulndb.SharedDB(self.shared_with("gen-1", 2), grype=self.grype)
        c.values, c.log = sent.extend, lambda *a: None
        c.db.status = lambda cancel=None: asked.append(1) or status(len(asked))
        steps = iter(steps + [None])

        def wait(timeout=None):
            at = next(steps)
            if at is None:
                c.stopping = True
            else:
                clock[0] = at
        c.lock.wait = wait
        with mock.patch.object(connector.time, "monotonic", lambda: clock[0]):
            c._report_db()
        return [json.loads(i["value"]) for i in sent], len(asked)

    def test_a_copy_that_could_not_be_read_is_tried_again_after_ten_minutes(self):
        bad, good = {"built": "", "rows": None, "reason": "no"}, {"built": BUILT, "rows": 2, "reason": ""}
        self.assertEqual(self.told(lambda n: bad if n < 3 else good, [1.0, 599.0, 600.0, 601.0, 1200.0, 9999.0]),
                         ([bad, good], 3))

    def test_a_bug_in_the_status_is_told_in_words_and_tried_again(self):
        def status(n):
            if n == 1:
                raise KeyError("x")
            raise tools.Stopped("stopped")
        sent, asked = self.told(status, [600.0, 1200.0])
        self.assertEqual(([s["reason"] for s in sent], asked),
                         (["the connector failed (KeyError); its log has the detail"], 2))

    def test_one_scan_keeps_the_copy_it_started_with(self):
        self.assertEqual(self.updater(self.staging).returncode, 0)
        current = self.edge_copy()
        db = vulndb.SharedDB(current, grype=self.grype).pinned()
        self.assertEqual(db.folder, os.path.realpath(current))
        # The edge swaps in a newer copy during the scan.
        shared = os.path.dirname(current)
        os.makedirs(os.path.join(shared, "gen-2", "6"))
        with open(os.path.join(shared, "gen-2", "6", "vulnerability.db"), "w") as fh:
            fh.write("2026-12-15T06:00:00Z")
        os.remove(current)
        os.symlink("gen-2", current)
        self.assertEqual(db.built(), BUILT)
        self.assertEqual(vulndb.SharedDB(current, grype=self.grype).built(), "2026-12-15T06:00:00Z")
        self.assertTrue(vulndb.SharedDB("", grype=self.grype).pinned().predates())

    def test_an_unreadable_copy_is_logged_once_per_copy_not_on_each_scan(self):
        from types import SimpleNamespace
        from sbom import connector, policy
        self.assertEqual(self.updater(self.staging).returncode, 0)  # the stand-in's db is no SQLite file
        current = self.edge_copy()
        with open(os.path.join(self.fake, "matches"), "w") as fh:
            json.dump([{"vulnerability": {"id": "CVE-2023-32681"}, "artifact": {"id": "p1"}}], fh)
        c = connector.SbomConnector()
        c.db, warns = vulndb.SharedDB(current, grype=self.grype), []
        c.log = lambda message, level="info": level == "warn" and warns.append(message)
        c.store = SimpleNamespace(load=lambda key: {"commit": ""}, get_sbom=lambda key, commit: ({}, []),
                                  save=lambda key, state: None)
        c._publish = c._analysers = c._report = lambda *a, **k: None
        t = SimpleNamespace(kind=policy.SBOM, url="upload.cdx.json", published=True, secrets={},
                            fetch=os.path.join(self.dir, "upload.cdx.json"), key="k", address={})

        def scan():
            work = tempfile.mkdtemp(dir=self.dir)
            c._scan_in(t, True, tools.Cancel(), True, 60, {"commit": ""}, work)

        scan()
        scan()  # the same copy: nothing more to say
        self.assertEqual(len(warns), 1)
        self.assertIn("upload.cdx.json: its vulnerabilities have no published_date", warns[0])
        self.assertIn("file is not a database", warns[0])
        shared = os.path.dirname(current)  # the edge swaps in a new copy, as unreadable
        shutil.copytree(os.path.join(shared, "gen-1"), os.path.join(shared, "gen-2"))
        os.remove(current)
        os.symlink("gen-2", current)
        scan()
        scan()
        self.assertEqual(len(warns), 2)
        self.assertIn("file is not a database", warns[1])

    def connector_on(self, current):
        """An SbomConnector on the edge copy `current`, its scans, rows and
        queue in memory (as test_an_unreadable_copy_... drives _scan_in)."""
        from types import SimpleNamespace
        from sbom import connector, policy
        with open(os.path.join(self.fake, "matches"), "w") as fh:
            json.dump([{"vulnerability": {"id": "CVE-2023-32681"}, "artifact": {"id": "p1"}}], fh)
        c = connector.SbomConnector()
        c.settings, c.db = {"vulnerabilities": True}, vulndb.SharedDB(current, grype=self.grype)
        c.log = lambda message, level="info": None
        saved, sent, queued = {}, [], []
        c.store = SimpleNamespace(load=lambda key: saved.get(key), get_sbom=lambda key, commit: ({}, []),
                                  save=lambda key, state: saved.__setitem__(key, dict(state)))
        c._publish = lambda t, output, rows, *a, **k: sent.append((output, rows))
        c._analysers = lambda *a, **k: None
        c._enqueue = queued.append
        t = SimpleNamespace(id="s1", kind=policy.SBOM, url="upload.cdx.json", published=True, secrets={},
                            fetch=os.path.join(self.dir, "upload.cdx.json"), key="k", address={},
                            error="", queued=False, waiting_on=None)
        c.targets = {"s1": t}

        def scan(state=None):
            del sent[:]
            c._scan_in(t, False, tools.Cancel(), c._vulns_on(), 60,
                       saved.get("k", {"commit": ""}) if state is None else state, tempfile.mkdtemp(dir=self.dir))
            return {o: r for o, r in sent}
        return c, t, scan, queued

    def test_a_scan_before_the_first_copy_is_matched_again_once_it_arrives(self):
        # T1921: on an empty edge the first scans ran before the updater's first
        # download ended; they said 0 vulnerabilities and waited a day.
        current = os.path.join(self.dir, "connector_shared", "current")
        c, t, scan, queued = self.connector_on(current)
        rows = scan()
        self.assertEqual([(m["vuln_status"], m.get("total_vulns", "none")) for m in rows["metadata"]],
                         [("waiting", "none")])  # no count: never a clean 0
        self.assertEqual(rows["vulnerabilities"], [])
        c._copy_arrived()
        self.assertEqual(queued, [])  # still no copy: nothing to do
        self.assertEqual(self.updater(self.staging).returncode, 0)
        self.edge_copy()
        c._copy_arrived()
        self.assertEqual(queued, [t])
        self.assertIsNone(t.waiting_on)
        del queued[:]
        c._copy_arrived()
        self.assertEqual(queued, [])  # queued once
        rows = scan()
        self.assertEqual([(m["scan_type"], m["vuln_status"], m["total_vulns"]) for m in rows["metadata"]],
                         [("rematch", "matched", 1)])
        self.assertEqual([r["vulnerability_id"] for r in rows["vulnerabilities"]], ["CVE-2023-32681"])
        self.assertEqual(scan(), {})  # kept: the same copy, nothing to send again

    def test_a_copy_grype_rejects_waits_for_the_next_one(self):
        os.makedirs(os.path.join(self.staging, "6"))  # loaded by hand (connector-shared-load): Grype says invalid
        with open(os.path.join(self.staging, "6", "vulnerability.db"), "w") as fh:
            fh.write("broken")
        current = self.edge_copy()
        c, t, scan, queued = self.connector_on(current)
        self.assertEqual([m["vuln_status"] for m in scan()["metadata"]], ["waiting"])
        c._copy_arrived()
        self.assertEqual(queued, [])  # the same copy: not matched again on every tick
        # kept with the scan, so a restart does not try it again either (T2008)
        self.assertEqual(c.store.load("k")["waiting_on"], os.path.realpath(current))
        shared = os.path.dirname(current)
        os.makedirs(os.path.join(shared, "gen-2", "6"))
        with open(os.path.join(shared, "gen-2", "6", "vulnerability.db"), "w") as fh:
            fh.write(BUILT)
        os.remove(current)
        os.symlink("gen-2", current)
        c._copy_arrived()
        self.assertEqual(queued, [t])
        self.assertEqual([m["vuln_status"] for m in scan()["metadata"]], ["matched"])

    def test_vuln_status_says_why_nothing_was_matched(self):
        c, t, scan, queued = self.connector_on("")
        rows = scan()
        self.assertEqual([(m["vuln_status"], "total_vulns" in m) for m in rows["metadata"]], [("predates", False)])
        c.settings["vulnerabilities"] = False
        rows = scan({"commit": ""})
        self.assertEqual([(m["vuln_status"], "total_vulns" in m) for m in rows["metadata"]], [("off", False)])
        self.assertNotIn("vulnerabilities", rows)
        c._copy_arrived()
        self.assertEqual(queued, [])

    def test_a_scan_kept_by_1_2_0_is_matched_once_more_to_say_its_status(self):
        self.assertEqual(self.updater(self.staging).returncode, 0)
        c, t, scan, queued = self.connector_on(self.edge_copy())
        rows = scan({"commit": "", "db_built": BUILT, "vulns_on": True})  # 1.2.0's state
        self.assertEqual([(m["scan_type"], m["vuln_status"]) for m in rows["metadata"]], [("rematch", "matched")])
        self.assertEqual(scan(), {})

    def test_init_removes_the_database_1_0_0_kept_per_connection(self):
        state = os.path.join(self.dir, "state")
        for d in ("grype-db/6", "grype-db.next/6", "grype-db.old", "vulndb-import", "data"):
            os.makedirs(os.path.join(state, d))
        open(os.path.join(state, "grype-db", "6", "vulnerability.db"), "w").close()
        open(os.path.join(state, "grype-db.checked"), "w").close()
        open(os.path.join(state, "vulndb-import", "vulnerability-db.tar.zst"), "w").close()
        said = []
        vulndb.forget_own(state, lambda m, level="info": said.append((level, m)))
        self.assertEqual(sorted(os.listdir(state)), ["data", "vulndb-import"])
        self.assertTrue(os.path.exists(os.path.join(state, "vulndb-import", "vulnerability-db.tar.zst")))
        self.assertEqual(len(said), 1)
        self.assertIn("no longer read", said[0][1])
        vulndb.forget_own(state)  # a second start: nothing left to do
        vulndb.forget_own(os.path.join(self.dir, "fresh"))


# vulnerability_handles as Grype 0.116 writes it (grype/db/v6 through gorm and
# glebarez/sqlite: a datetime is text, "2023-05-26 18:15:00+00:00") and as
# `grype db update` leaves it hydrated: an index on name, case ignored.
HANDLES = ("CREATE TABLE `vulnerability_handles` (`id` integer PRIMARY KEY AUTOINCREMENT,`name` text NOT NULL,"
           "`status` text NOT NULL,`published_date` datetime,`modified_date` datetime,`withdrawn_date` datetime,"
           "`provider_id` text NOT NULL,`blob_id` integer)",
           "CREATE INDEX `idx_vulnerability_handles_name` ON `vulnerability_handles`(`name` COLLATE NOCASE)")


def _grype_db(folder, handles):
    os.makedirs(os.path.join(folder, "6"), exist_ok=True)
    con = sqlite3.connect(os.path.join(folder, vulndb.DB_FILE))
    for q in HANDLES:
        con.execute(q)
    con.executemany("INSERT INTO vulnerability_handles (name, status, published_date, provider_id) "
                    "VALUES (?, 'active', ?, ?)", handles)
    con.commit()
    con.close()


class PublishedDateTest(unittest.TestCase):
    """Each vulnerabilities row's published_date comes from the copy Grype
    matched against (OtDots CUSTOM-13: kept 2026-12-15), read-only."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="vulndb-published-")
        _grype_db(self.dir, [
            ("CVE-2023-32681", "2023-05-26 18:15:00+00:00", "nvd"),
            ("CVE-2023-32681", "2023-05-22 20:30:00+00:00", "debian"),
            ("GHSA-j8r2-6x86-q33q", "2023-06-01 00:00:00+00:00", "github"),
            ("GHSA-only-github", "2024-01-02 03:04:05+00:00", "github"),
            ("CVE-2099-0001", None, "nvd"),
        ])
        for d, _, files in os.walk(self.dir, topdown=False):
            for f in files:
                os.chmod(os.path.join(d, f), 0o444)
            os.chmod(d, 0o555)

    def tearDown(self):
        for d, _, _ in os.walk(self.dir):
            os.chmod(d, 0o755)
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_the_earliest_day_of_each_id_case_ignored_from_a_read_only_copy(self):
        before = _listing(self.dir)
        got = vulndb.SharedDB(self.dir).published({"cve-2023-32681", "GHSA-only-github", "CVE-2099-0001",
                                                   "CVE-0000-0000", ""})
        self.assertEqual(got, ({"CVE-2023-32681": "2023-05-22", "GHSA-ONLY-GITHUB": "2024-01-02"}, ""))
        self.assertEqual(_listing(self.dir), before)

    def test_more_ids_than_one_query_names(self):
        ids = {"CVE-1-%d" % i for i in range(vulndb.IDS_PER_QUERY * 2 + 1)} | {"GHSA-only-github"}
        self.assertEqual(vulndb.published_dates(self.dir, ids), {"GHSA-ONLY-GITHUB": "2024-01-02"})

    def test_the_lookup_uses_grypes_name_index(self):
        con = sqlite3.connect(os.path.join(self.dir, vulndb.DB_FILE))
        plan = " ".join(str(r) for r in con.execute(
            "EXPLAIN QUERY PLAN SELECT upper(name), min(published_date) FROM vulnerability_handles "
            "WHERE name COLLATE NOCASE IN (?, ?) AND published_date IS NOT NULL GROUP BY upper(name)", ["A", "B"]))
        con.close()
        self.assertIn("USING INDEX", plan)

    def test_rows_carry_it_cve_first_then_the_matched_id(self):
        doc = {"matches": [
            {"vulnerability": {"id": "GHSA-j8r2-6x86-q33q"}, "relatedVulnerabilities": [{"id": "CVE-2023-32681"}],
             "artifact": {"id": "a1"}},
            {"vulnerability": {"id": "GHSA-only-github"}, "relatedVulnerabilities": [{"id": "CVE-2000-0404"}],
             "artifact": {"id": "a1"}},
            {"vulnerability": {"id": "CVE-0000-0000"}, "artifact": {"id": "a1"}},
        ]}
        ids = scan.vulnerability_ids(doc)
        self.assertEqual(ids, {"GHSA-j8r2-6x86-q33q", "CVE-2023-32681", "GHSA-only-github", "CVE-2000-0404",
                               "CVE-0000-0000"})
        dates, why = vulndb.SharedDB(self.dir).published(ids)
        self.assertEqual(why, "")
        rows = scan.vulnerability_rows(doc, dates)
        self.assertEqual([(r["vulnerability_id"], r["published_date"]) for r in rows],
                         [("CVE-2023-32681", "2023-05-22"), ("CVE-2000-0404", "2024-01-02"), ("CVE-0000-0000", "")])

    def test_a_copy_that_cannot_be_read_costs_the_dates_not_the_scan(self):
        self.assertEqual(vulndb.SharedDB("").published({"CVE-2023-32681"}), ({}, ""))
        self.assertEqual(vulndb.SharedDB(self.dir).published(set()), ({}, ""))
        missing = tempfile.mkdtemp(prefix="vulndb-none-")
        broken = tempfile.mkdtemp(prefix="vulndb-broken-")
        try:
            got, why = vulndb.SharedDB(missing).published({"CVE-2023-32681"})
            self.assertEqual(got, {})
            self.assertIn("is not in the shared copy", why)
            os.makedirs(os.path.join(broken, "6"))
            with open(os.path.join(broken, vulndb.DB_FILE), "w") as fh:
                fh.write("2026-12-14T06:00:00Z")  # the stand-in grype's database
            got, why = vulndb.SharedDB(broken).published({"CVE-2023-32681"})
            self.assertEqual(got, {})
            self.assertTrue(why.startswith(vulndb.DB_FILE + ": "), why)
        finally:
            shutil.rmtree(missing, ignore_errors=True)
            shutil.rmtree(broken, ignore_errors=True)

    def test_a_readable_copy_logs_nothing_and_a_second_url_stays_silent(self):
        from sbom import connector
        c = connector.SbomConnector()
        lines = []
        c.log = lambda message, level="info": lines.append((level, message))
        old, new = vulndb.SharedDB("/copies/old"), vulndb.SharedDB("/copies/new")
        c._dates_missing(old, "repo-a", "")  # dates read: nothing to say
        self.assertEqual(lines, [])
        for url in ("repo-a", "repo-b", "repo-a"):
            c._dates_missing(old, url, "6/vulnerability.db: file is not a database")
        c._dates_missing(new, "repo-a", "6/vulnerability.db: file is not a database")
        self.assertEqual([lv for lv, _ in lines], ["warn", "warn"])
        self.assertIn("repo-a: its vulnerabilities have no published_date", lines[0][1])
        self.assertIn("file is not a database", lines[1][1])


def _listing(folder):
    return sorted((os.path.relpath(os.path.join(d, f), folder), os.stat(os.path.join(d, f)).st_mtime_ns)
                  for d, _, files in os.walk(folder) for f in files)


@unittest.skipUnless(os.environ.get("SBOM_REAL_GRYPE") == "1" and os.access(tools.GRYPE, os.X_OK),
                     "downloads Grype's database (about a minute): SBOM_REAL_GRYPE=1 tests/run, after build.sh")
class RealGrypeTest(unittest.TestCase):
    """The bundled Grype downloads into staging, then reads the copy made
    read-only as the edge leaves it, through `current`, and writes nothing
    there."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="vulndb-real-")

    def tearDown(self):
        for d, _, _ in os.walk(self.dir):
            os.chmod(d, 0o755)
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_real_grype_matches_from_a_read_only_copy(self):
        shared = os.path.join(self.dir, "connector_shared")
        gen = os.path.join(shared, "gen-1")
        os.makedirs(gen)
        built = vulndb.update(gen)
        self.assertTrue(built)
        for d, _, files in os.walk(gen, topdown=False):
            for f in files:
                os.chmod(os.path.join(d, f), 0o444)
            os.chmod(d, 0o555)
        os.symlink("gen-1", os.path.join(shared, "current"))
        before = _listing(gen)
        src, work = os.path.join(self.dir, "src"), os.path.join(self.dir, "work")
        os.makedirs(src)
        os.makedirs(work)
        with open(os.path.join(src, "requirements.txt"), "w") as fh:
            fh.write("django==2.0.0\n")
        sbom = os.path.join(work, "sbom.json")
        tools.run([tools.SYFT, "dir:" + src, "-q", "-o", "json=" + sbom], 300,
                  env={"SYFT_CHECK_FOR_APP_UPDATE": "false"})
        db = vulndb.SharedDB(os.path.join(shared, "current")).pinned()
        self.assertEqual(db.built(), built)
        status = db.status()
        self.assertEqual((status["built"], status["reason"]), (built, ""))
        self.assertGreater(status["rows"], 100000)
        found = db.match(sbom, os.path.join(work, "grype.json"), 300, tools.Cancel())
        self.assertTrue(any(m["artifact"]["name"] == "django" for m in found["matches"]))
        dates, why = db.published(scan.vulnerability_ids(found))
        self.assertEqual(why, "")
        rows = scan.vulnerability_rows(found, dates)
        days = [r["published_date"] for r in rows if r["published_date"]]
        self.assertTrue(days, rows)
        self.assertTrue(all(re.match(r"^\d{4}-\d{2}-\d{2}$", d) for d in days), days)
        self.assertEqual(_listing(gen), before)


if __name__ == "__main__":
    unittest.main()
