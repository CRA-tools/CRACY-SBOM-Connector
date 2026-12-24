"""A scan's own row on the analysers output (T1906): a failed scan says why
within seconds, a scan that ends well says ok, a cancelled one cancelled; each
says scanning first (1.2.14), a second Run scan meanwhile is refused; and the row is never kept for a replay."""

import os
import re
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from sbom import connector, repo, scan, tools  # noqa: E402

import test_rows  # noqa: E402

URL = "https://github.com/otdots-qa/no-such-repository"


class ScanRow(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.mkdtemp(prefix="sbom-scanrow-")
        self.events, self.cond = [], threading.Condition()
        self.c = connector.SbomConnector()
        self.c.rows = self._rows
        self.c.log = lambda message, level="info": None
        self.c.link = lambda connected, reason="": None
        self.c.values = lambda items: None  # the database's status: test_vulndb.py
        env = {"OTCONN_DATA_DIR": os.path.join(self.state, "data"), "TMPDIR": os.path.join(self.state, "tmp")}
        with mock.patch.dict(os.environ, env):
            self.c.init({"settings": {"vulnerabilities": False, "timeout_sec": 60}, "state_dir": self.state})
        # No scan here reaches scansible, so no unpack of the Ansible collections:
        # its thread would go on writing ~25,000 files after tearDown (T2014).
        self.c.collections.start = lambda: False

    def tearDown(self):
        self.c.stop({})
        shutil.rmtree(self.state, ignore_errors=True)
        self.assertFalse(os.path.exists(self.state), "the test left its state folder behind")

    def _rows(self, target, output, rows):
        with self.cond:
            self.events.append((target, output, rows))
            self.cond.notify_all()

    def start(self, url=URL, tid="t1", secrets=None, url_type="repository"):
        self.c.start({"subscriptions": [{"target": tid, "kind": "stream", "secrets": secrets or {},
                                          "address": {"url": url, "url_type": url_type,
                                                      "poll_interval_sec": 0}}]})

    def scan_rows(self, n=1, wait=20):
        deadline = time.time() + wait
        with self.cond:
            while len(self._scan_rows()) < n and time.time() < deadline:
                self.cond.wait(0.2)
        return self._scan_rows()

    def _all_scan_rows(self):
        return [r for _, o, rows in self.events if o == "analysers" for r in rows if r["analyser"] == "scan"]

    def _scan_rows(self):
        """How each scan ended: its scan rows but the scanning one."""
        return [r for r in self._all_scan_rows() if r["status"] != "scanning"]

    def test_a_failed_fetch_says_why_and_is_not_kept(self):
        with mock.patch.object(scan, "head", side_effect=tools.ToolFailed("repository not found")):
            self.start()
            rows = self.scan_rows()
        self.assertEqual(len(rows), 1, self.events)
        r = rows[0]
        self.assertEqual((r["status"], r["words"], r["source_url"]), ("failed", "repository not found", URL))
        self.assertTrue(r["scan_xuid"])
        self.assertEqual([o for _, o, _ in self.events], ["analysers"] * 2)  # scanning, failed; nothing else
        t = self.c.targets["t1"]
        self.assertIsNone(self.c.store.get_rows(t.key, "analysers"))
        self.assertFalse(t.published)  # a later keep still replays the stored outputs

    def test_a_good_scan_after_a_failed_one_says_ok_after_its_metadata(self):
        with mock.patch.object(scan, "head", side_effect=tools.ToolFailed("could not resolve host")):
            self.start()
            self.assertEqual(self.scan_rows()[0]["status"], "failed")
        with mock.patch.object(scan, "head", return_value="c0ffee"), \
                mock.patch.object(scan, "clone", return_value={"submodules": []}), \
                mock.patch.object(scan, "syft_repository", side_effect=lambda *a: dict(test_rows.SYFT)), \
                mock.patch.object(repo, "trim"), \
                mock.patch.object(repo, "submodule_packages", return_value=[]), \
                mock.patch.object(repo, "copied_packages", return_value=[]):
            self.assertTrue(self.c.action({"name": "run_scan", "target": "t1"}))
            rows = self.scan_rows(2)
        self.assertEqual([r["status"] for r in rows], ["failed", "ok"])
        self.assertEqual(rows[1]["words"], "")
        self.assertNotEqual(rows[0]["scan_xuid"], rows[1]["scan_xuid"])
        outputs = [o for _, o, _ in self.events]
        self.assertLess(outputs.index("metadata"), len(outputs) - 1 - outputs[::-1].index("analysers"))

    def test_a_refused_address_says_why_when_it_starts(self):
        self.start("http://10.0.0.1/x")
        rows = self.scan_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "failed")
        self.assertEqual(rows[0]["words"], self.c.targets["t1"].error)
        self.assertTrue(rows[0]["words"])

    def test_an_unexpected_error_names_its_type_not_a_traceback(self):
        with mock.patch.object(scan, "head", side_effect=RuntimeError("secret detail")):
            self.start()
            rows = self.scan_rows()
        self.assertEqual(rows[0]["words"], "the connector failed (RuntimeError); its log has the detail")

    def test_a_cancelled_scan_says_cancelled(self):
        with mock.patch.object(scan, "head", side_effect=tools.Stopped()):
            self.start()
            self.scan_rows()
        self.assertEqual([(r["status"], r["words"], r["source_url"]) for r in self._all_scan_rows()],
                         [("scanning", "60", URL), ("cancelled", "", URL)])

    def test_a_scan_says_scanning_first_and_a_second_run_scan_is_refused_until_it_ends(self):
        started, go = threading.Event(), threading.Event()

        def head(url, token, cancel):
            started.set()
            go.wait(20)
            raise tools.ToolFailed("repository not found")
        with mock.patch.object(scan, "head", side_effect=head):
            self.start()
            self.assertTrue(started.wait(20))
            t = self.c.targets["t1"]
            # The row is out before the scan's first step, its words the time limit in seconds.
            self.assertEqual([(r["status"], r["words"], r["source_url"]) for r in self._all_scan_rows()],
                             [("scanning", "60", URL)])
            with self.assertRaises(ValueError) as e:
                self.c.action({"name": "run_scan", "target": "t1"})
            self.assertEqual(str(e.exception), "a scan of %s is already running: its result shows when it ends" % URL)
            self.assertFalse(t.cancel.is_set())  # the running scan goes on, and nothing waits behind it
            self.assertFalse(t.queued or t.run_scan)
            go.set()
            self.assertEqual([r["status"] for r in self.scan_rows()], ["failed"])
            deadline = time.time() + 10
            while t.scanning and time.time() < deadline:
                time.sleep(0.05)
            self.assertIn("started", self.c.action({"name": "run_scan", "target": "t1"})["message"])
            self.assertEqual([r["status"] for r in self.scan_rows(2)], ["failed", "failed"])
        self.assertEqual([r["status"] for r in self._all_scan_rows()], ["scanning", "failed"] * 2)

    def test_a_run_scan_in_the_analysers_phase_replaces_it_and_the_scan_stays_ok(self):
        inside = threading.Event()

        def analysers(t, run_scan, commit, doc, tree, state, cancel, work, published):
            inside.set()
            for _ in range(200):
                cancel.check()
                time.sleep(0.05)
        patches = self._good_scan() + [mock.patch.object(self.c, "_analysers", side_effect=analysers)]
        for p in patches:
            p.start()
        try:
            self.start()
            self.assertTrue(inside.wait(20))
            inside.clear()
            self.assertIn("started", self.c.action({"name": "run_scan", "target": "t1"})["message"])
            self.assertTrue(inside.wait(20))
            self.c.stop({})
        finally:
            for p in patches:
                p.stop()
        self.assertEqual([r["status"] for r in self._all_scan_rows()], ["scanning", "ok"] * 2)

    def test_the_reason_is_cut(self):
        with mock.patch.object(scan, "head", side_effect=tools.ToolFailed("x" * 10000)):
            self.start()
            rows = self.scan_rows()
        self.assertLessEqual(len(rows[0]["words"].encode()), 4096)

    def test_no_secret_reaches_the_row(self):
        token = "ghp_s3cretTokenValue"
        why = "git: fatal: unable to access 'https://x-access-token:%s@github.com/a/b/': 403 (%s)" % (token, token)
        with mock.patch.object(scan, "head", side_effect=tools.ToolFailed(why)):
            self.start(secrets={"token": token})
            words = self.scan_rows()[0]["words"]
        self.assertNotIn(token, words)
        self.assertNotIn("x-access-token", words)
        self.assertIn("https://***@github.com/a/b/", words)
        self.assertIn("403 (***)", words)

    def test_a_registry_password_is_not_in_the_row(self):
        with mock.patch.object(scan, "syft_image",
                               side_effect=tools.ToolFailed("registry said no to user bob with pw hunter2-long")):
            self.start("alpine:3.20", url_type="image", secrets={"registry_password": "hunter2-long"})
            r = self.scan_rows()[0]
        self.assertEqual(r["words"], "registry said no to user bob with pw ***")
        self.assertEqual(r["source_url"], "alpine:3.20")

    # --- no edge path in the words (1.2.4, T1965) ---------------------------

    def assertNoEdgePath(self, words):
        self.assertNotIn(self.state, words)
        self.assertIsNone(re.search(r"(?<![\w.~/-])/(?!/)\w", words), words)

    def start_sbom(self, name="bom.json"):
        folder = os.path.join(self.state, "connector_files", "org1", "conn1")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, "u-1234")
        with open(path, "w") as fh:
            fh.write("{}")
        self.c.start({"subscriptions": [{"target": "s1", "kind": "stream", "secrets": {}, "address": {
            "url_type": "sbom", "poll_interval_sec": 0,
            "document": {"path": path, "name": name, "size": 2, "sha256": "00"}}}]})
        return path

    def test_a_failed_conversion_names_the_uploaded_file_not_its_path(self):
        def convert(src, out, timeout, cancel):
            raise tools.ToolFailed("syft failed: unable to decode sbom:%s: no format found" % src)
        with mock.patch.object(scan, "syft_convert", side_effect=convert):
            path = self.start_sbom()
            r = self.scan_rows()[0]
        self.assertEqual(r["words"], "syft failed: unable to decode sbom:bom.json: no format found")
        self.assertNotIn(path, r["words"])
        self.assertEqual(r["source_url"], "sbom:s1/bom.json")

    def test_a_failed_read_of_the_upload_names_the_file(self):
        def convert(src, out, timeout, cancel):
            raise OSError(13, "Permission denied", src)
        with mock.patch.object(scan, "syft_convert", side_effect=convert):
            self.start_sbom("app spdx.json")
            words = self.scan_rows()[0]["words"]
        self.assertEqual(words, "[Errno 13] Permission denied: 'app spdx.json'")

    def test_a_failed_fetch_into_the_work_folder_names_the_path_in_the_source(self):
        def clone(url, token, tree, commit, timeout, cancel):
            raise OSError(28, "No space left on device", os.path.join(tree, "src", "app.py"))
        with mock.patch.object(scan, "head", return_value="c0ffee"), mock.patch.object(scan, "clone", side_effect=clone):
            self.start()
            words = self.scan_rows()[0]["words"]
        self.assertEqual(words, "[Errno 28] No space left on device: 'src/app.py'")

    def test_the_copy_itself_is_the_sources_address(self):
        def clone(url, token, tree, commit, timeout, cancel):
            raise tools.ToolFailed("git clone into %s failed: early EOF" % tree)
        with mock.patch.object(scan, "head", return_value="c0ffee"), mock.patch.object(scan, "clone", side_effect=clone):
            self.start()
            words = self.scan_rows()[0]["words"]
        self.assertEqual(words, "git clone into %s failed: early EOF" % URL)

    def test_a_failed_fetch_keeps_the_full_url(self):
        why = "git: fatal: repository '%s/' not found" % URL
        with mock.patch.object(scan, "head", side_effect=tools.ToolFailed(why)):
            self.start()
            self.assertEqual(self.scan_rows()[0]["words"], why)

    def test_a_secret_with_a_slash_is_replaced_before_paths_are(self):
        # The token holds an edge path (/tmp exists), so rewriting paths first would
        # leave "ab+cdEf" in the words (T1995).
        token = "ab+/tmp/cdEf"
        def clone(url, token_, tree, commit, timeout, cancel):
            raise tools.ToolFailed("git clone into %s with %s failed" % (tree, token))
        with mock.patch.object(scan, "head", return_value="c0ffee"), mock.patch.object(scan, "clone", side_effect=clone):
            self.start(secrets={"token": token})
            words = self.scan_rows()[0]["words"]
        self.assertEqual(words, "git clone into %s with *** failed" % URL)

    def test_a_resolved_path_is_rewritten_as_the_written_one(self):
        # A tool may quote the upload or the work folder through a symlink or a ".." (T1998).
        real = os.path.join(self.state, "real")
        os.makedirs(os.path.join(real, "connector_files"))
        os.makedirs(os.path.join(real, "tmp"))
        link = os.path.join(self.state, "link")
        os.symlink(real, link)
        doc = os.path.join(real, "connector_files", "u-1234")
        t = connector.Target("t1", {"url_type": "sbom", "document": {"name": "bom.json"}}, {})
        t.fetch = os.path.join(link, "connector_files", "u-1234")
        tmp = os.path.join(link, "tmp")
        for words, want in (
                ("grype failed: sbom:%s: bad" % doc, "grype failed: sbom:bom.json: bad"),
                ("open %s/../connector_files/u-1234: denied" % os.path.join(link, "tmp"), "open bom.json: denied"),
                ("cannot read %s/scan-ab12/ansible/tree/a/b.yml" % os.path.join(real, "tmp"),
                 "cannot read a/b.yml")):
            got = connector._unpath(words, t, tmp)
            self.assertEqual(got, want)
            self.assertNoEdgePath(got)

    def test_unpath(self):
        tmp = os.path.join(self.state, "tmp")
        t = connector.Target("t1", {"url": URL, "url_type": "repository"}, {})
        work = os.path.join(tmp, "scan-ab12")
        for words, want in (
                # an analyser's failure inside its own copy of the source
                ("ansible: cannot read %s/ansible/tree/roles/web/main.yml." % work,
                 "ansible: cannot read roles/web/main.yml."),
                ("grype failed: open %s/grype.json: no such file" % work, "grype failed: open grype.json: no such file"),
                ("cannot write /var/lib/otdots/cache/x: read-only", "cannot write x: read-only"),
                ("image ghcr.io/owner/image:1.0 not found at https://ghcr.io/v2/owner/image",
                 "image ghcr.io/owner/image:1.0 not found at https://ghcr.io/v2/owner/image"),
                ("a/b and 1/2 and / stay", "a/b and 1/2 and / stay"),
                # a server's path quoted without its host is not the edge's
                ("GET /v2/owner/image/manifests/1.0: 401", "GET /v2/owner/image/manifests/1.0: 401")):
            got = connector._unpath(words, t, tmp)
            self.assertEqual(got, want)
            if not got.startswith("GET "):
                self.assertNoEdgePath(got)

    def test_a_refused_address_with_a_password_in_it_is_not_echoed(self):
        self.start("https://u:pa55word@github.com/a/b")
        r = self.scan_rows()[0]
        self.assertNotIn("pa55word", r["words"] + r["source_url"])
        self.assertEqual(r["source_url"], "https://***@github.com/a/b")

    def test_an_analyser_fetch_that_fails_is_the_analysers_own_status(self):
        # A scan that kept its result and has an analyser to run fetches the source for it;
        # when that fails the analyser says why on its own row, and no scan row says failed.
        self.c.targets["t1"] = t = connector.Target("t1", {"url": URL, "url_type": "repository",
                                                                      "python_usage": True}, {"token": "tok-12345"})
        work = tempfile.mkdtemp(dir=self.state)
        with mock.patch.object(scan, "clone", side_effect=tools.ToolFailed("fetch of https://u:tok-12345@x/ failed")):
            self.c._analysers(t, True, "c0ffee", {}, None, {}, tools.Cancel(), work, False)
        rows = [r for _, o, rs in self.events if o == "analysers" for r in rs]
        self.assertEqual([(r["analyser"], r["status"]) for r in rows], [("python-usage", "queued"), ("python-usage", "failed")])
        self.assertIn("the source could not be fetched for this analyser", rows[-1]["words"])
        self.assertNotIn("tok-12345", rows[-1]["words"])
        self.assertEqual(self._scan_rows(), [])

    def _good_scan(self):
        return [mock.patch.object(scan, "head", return_value="c0ffee"),
                mock.patch.object(scan, "clone", return_value={"submodules": []}),
                mock.patch.object(scan, "syft_repository", side_effect=lambda *a: dict(test_rows.SYFT)),
                mock.patch.object(repo, "trim"),
                mock.patch.object(repo, "submodule_packages", return_value=[]),
                mock.patch.object(repo, "copied_packages", return_value=[])]

    def test_a_failure_after_the_ok_row_is_not_a_failed_scan(self):
        # What fails once the scan's rows are out (here the store's save) is not the scan's:
        # its row stays ok, and no failed scan row follows it (code review round 1).
        patches = self._good_scan() + [mock.patch.object(self.c.store, "save", side_effect=OSError(28, "No space left"))]
        for p in patches:
            p.start()
        try:
            self.start()
            self.scan_rows()
            time.sleep(1.5)
        finally:
            for p in patches:
                p.stop()
        self.assertEqual([r["status"] for r in self._scan_rows()], ["ok"], self.events)

    def test_an_analysers_copy_that_fails_is_that_analysers_row(self):
        t = connector.Target("t1", {"url": URL, "url_type": "repository", "python_usage": True}, {})
        tree = tempfile.mkdtemp(dir=self.state)
        work = tempfile.mkdtemp(dir=self.state)
        with mock.patch.object(os.path, "exists", return_value=True), \
                mock.patch.object(connector.an, "pypi_packages", return_value=["pkg:pypi/x@1"]), \
                mock.patch.object(shutil, "copytree", side_effect=OSError(28, "No space left on device")):
            row = self.c._run_one(t, connector.an.PYTHON_USAGE, "c0ffee", {}, tree, {}, tools.Cancel(), work, 60, "sx")
        self.assertEqual(row["status"], "failed")
        self.assertIn("No space left on device", row["words"])

    def test_a_secret_in_a_refused_address_is_not_echoed(self):
        self.start("http://10.0.0.1/x?token=tok-secret-99", secrets={"token": "tok-secret-99"})
        r = self.scan_rows()[0]
        self.assertNotIn("tok-secret-99", r["words"] + r["source_url"])


if __name__ == "__main__":
    unittest.main()
