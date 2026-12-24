"""A restart keeps each target's schedule (OtDots T2005, CC-108): only a
target never scanned, or added or changed while the connector runs, scans at
once; the others are due when their last scan's interval ends."""

import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from sbom import connector  # noqa: E402


def sub(tid, url, poll=3600):
    return {"target": tid, "kind": "stream", "secrets": {},
            "address": {"url": url, "url_type": "repository", "poll_interval_sec": poll}}


class Restart(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.mkdtemp(prefix="sbom-restart-")
        self.scanned, self.cond = [], threading.Condition()
        self.c = self.runtime()

    def tearDown(self):
        self.c.stop({})
        shutil.rmtree(self.state, ignore_errors=True)
        self.assertFalse(os.path.exists(self.state), "the test left its state folder behind")

    def runtime(self):
        """A fresh connector runtime on the same state folder, as after a restart."""
        c = connector.SbomConnector()
        c.log = lambda message, level="info": None
        c.link = lambda connected, reason="": None
        c.values = lambda items: None  # the database's status: test_vulndb.py
        c.rows = lambda target, output, rows: None
        c._scan = self._scan
        env = {"OTCONN_DATA_DIR": os.path.join(self.state, "data"), "TMPDIR": os.path.join(self.state, "tmp")}
        with mock.patch.dict(os.environ, env):
            c.init({"settings": {"vulnerabilities": False}, "state_dir": self.state})
        # The scans here are stand-ins, so no unpack of the Ansible collections:
        # its thread would go on writing ~25,000 files after tearDown (T2014).
        c.collections.start = lambda: False
        return c

    def _scan(self, t, run_scan):
        with self.cond:
            self.scanned.append(t.id)
            self.cond.notify_all()

    def kept(self, s, at, vuln_status=connector.VULN_OFF, vulns_on=False):
        t = connector.Target(s["target"], s["address"], {})
        self.c.store.save(t.key, {"commit": "c1", "at": at, "vuln_status": vuln_status, "vulns_on": vulns_on})

    def wait_scanned(self, n, wait=5):
        deadline = time.time() + wait
        with self.cond:
            while len(self.scanned) < n and time.time() < deadline:
                self.cond.wait(0.1)
        time.sleep(0.3)  # anything else due would be scanned by now too
        return list(self.scanned)

    def test_a_restart_scans_only_the_never_scanned_target(self):
        a, b = sub("a", "https://github.com/o/a"), sub("b", "https://github.com/o/b")
        self.kept(a, time.time() - 60)
        self.c.start({"subscriptions": [a, b]})
        self.assertEqual(self.wait_scanned(1), ["b"])
        self.assertGreater(self.c.targets["a"].next_at, time.time() + 3000)

    def test_a_scan_due_before_the_restart_runs_at_once(self):
        a = sub("a", "https://github.com/o/a")
        self.kept(a, time.time() - 7200)
        self.c.start({"subscriptions": [a]})
        self.assertEqual(self.wait_scanned(1), ["a"])

    def test_a_run_scan_only_target_waits_for_run_scan(self):
        a = sub("a", "https://github.com/o/a", poll=0)
        self.kept(a, time.time() - 7200)
        self.c.start({"subscriptions": [a]})
        self.assertEqual(self.wait_scanned(1, wait=1), [])
        self.assertIsNone(self.c.targets["a"].next_at)
        self.c.action({"name": "run_scan", "target": "a"})
        self.assertEqual(self.wait_scanned(1), ["a"])

    def test_a_target_added_or_changed_while_running_scans_at_once(self):
        a, b = sub("a", "https://github.com/o/a"), sub("b", "https://github.com/o/b")
        self.kept(a, time.time() - 60)
        self.kept(b, time.time() - 60)
        self.c.start({"subscriptions": [a]})
        self.assertEqual(self.wait_scanned(1, wait=1), [])
        self.c.start({"subscriptions": [a, b]})  # b added: it alone scans
        self.assertEqual(self.wait_scanned(1), ["b"])
        a2 = dict(a, secrets={"token": "t"})  # a saved with a new token
        self.c.start({"subscriptions": [a2, b]})
        self.assertEqual(self.wait_scanned(2), ["b", "a"])

    def test_a_1_2_0_scan_and_a_waiting_one_are_matched_again(self):
        a, b = sub("a", "https://github.com/o/a"), sub("b", "https://github.com/o/b")
        self.kept(a, time.time() - 60, vuln_status=None)
        self.kept(b, time.time() - 60, vuln_status=connector.VULN_WAITING)
        self.c.start({"subscriptions": [a, b]})
        self.assertEqual(self.wait_scanned(1), ["a"])
        self.assertEqual(self.c.targets["b"].waiting_on, "")

    def test_a_run_scan_cut_by_a_restart_runs_at_once_in_the_next_runtime(self):
        # Add Repo restarts the runtime: a Run Scan it cuts short, and one still
        # waiting behind it, are not lost; the target that was not touched waits.
        a, b, c = (sub(x, "https://github.com/o/" + x) for x in "abc")
        for s in (a, b, c):
            self.kept(s, time.time() - 60)
        running = threading.Event()

        def blocking_scan(t, run_scan):
            self._scan(t, run_scan)
            running.set()
            while not t.cancel.is_set():
                time.sleep(0.05)
            raise connector.tools.Stopped(t.cancel.why)

        self.c._scan = blocking_scan
        self.c.start({"subscriptions": [a, b, c]})
        self.c.action({"name": "run_scan", "target": "a"})
        self.assertTrue(running.wait(5))
        self.c.action({"name": "run_scan", "target": "b"})  # waits behind a
        self.c.stop({})
        del self.scanned[:]
        self.c = self.runtime()
        self.c.start({"subscriptions": [a, b, c]})
        self.assertEqual(sorted(self.wait_scanned(2)), ["a", "b"])
        self.assertEqual(self.c.store.load(connector.Target("a", a["address"], {}).key).get("cut"), True)

    def test_changing_match_vulnerabilities_rescans_at_once(self):
        # Saving the setting restarts the runtime: every target scanned with it
        # set otherwise is matched again at once, not at its next poll.
        a, b = sub("a", "https://github.com/o/a"), sub("b", "https://github.com/o/b")
        self.kept(a, time.time() - 60, vulns_on=True, vuln_status=connector.VULN_MATCHED)
        self.kept(b, time.time() - 60)
        self.c.start({"subscriptions": [a, b]})  # turned off: this runtime has vulnerabilities off
        self.assertEqual(self.wait_scanned(1), ["a"])

    def test_a_scan_that_keeps_its_result_moves_the_schedule(self):
        # A repository unchanged for days: each poll keeps the last result, and
        # the time it did so is what a restart counts from, not the last clone.
        a = sub("a", "https://github.com/o/a")
        t = connector.Target("a", a["address"], {})
        t.cancel = connector.tools.Cancel()
        old = time.time() - 5 * 86400
        self.c.store.save(t.key, {"commit": "c1", "at": old, "vuln_status": connector.VULN_OFF,
                                  "db_built": "", "vulns_on": False, "cut": True})
        self.c.store.put_sbom(t.key, "c1", {"artifacts": []}, [])
        with mock.patch.object(connector.scan, "head", return_value="c1"):
            connector.SbomConnector._scan(self.c, t, False)
        kept = self.c.store.load(t.key)
        self.assertGreater(kept["at"], time.time() - 60)
        self.assertNotIn("cut", kept)  # the next restart keeps its schedule again

    def blocked_runtime(self):
        """a running (its scan held until release), b waiting behind it."""
        a, b = sub("a", "https://github.com/o/a"), sub("b", "https://github.com/o/b")
        for s in (a, b):
            self.kept(s, time.time() - 60)
        running, release = threading.Event(), threading.Event()

        def scan(t, run_scan):  # ends well, whatever the stop asked
            self._scan(t, run_scan)
            running.set()
            release.wait(5)

        self.c._scan = scan
        self.c.start({"subscriptions": [a, b]})
        self.c.action({"name": "run_scan", "target": "a"})
        self.assertTrue(running.wait(5))
        self.c.action({"name": "run_scan", "target": "b"})
        keys = [connector.Target(s["target"], s["address"], {}).key for s in (a, b)]
        return keys, release

    def test_a_scan_that_ends_well_during_the_stop_is_not_marked(self):
        # The stop waits for the worker: a scan that ends well meanwhile kept its
        # result, so it needs no second scan; the one still waiting does (T2008).
        (ka, kb), release = self.blocked_runtime()
        worker = self.c.worker
        join = worker.join

        def released_during_the_wait(timeout=None):
            # a ends only once the stop began: released before it, the worker
            # could start b first, and b's scan would end well too (T2014).
            release.set()
            join(timeout)

        with mock.patch.object(worker, "join", released_during_the_wait):
            self.c.stop({})
        self.assertNotIn("cut", self.c.store.load(ka))
        self.assertTrue(self.c.store.load(kb).get("cut"))

    def test_a_scan_that_outlasts_the_stop_keeps_its_store(self):
        # The worker is still in a's scan when the stop's wait ends: a's store
        # is left to that scan, never written by both; b is still marked (T2008).
        (ka, kb), release = self.blocked_runtime()
        worker = self.c.worker
        with mock.patch.object(worker, "join", lambda timeout=None: None):
            self.c.stop({})
        self.assertTrue(worker.is_alive())
        self.assertNotIn("cut", self.c.store.load(ka))
        self.assertTrue(self.c.store.load(kb).get("cut"))
        release.set()
        worker.join(5)

    def test_the_rejected_copy_is_kept_across_a_restart(self):
        # A target scanned against a copy Grype rejected is not matched again
        # against that same copy after a restart, only at the next (T2008).
        a, b = sub("a", "https://github.com/o/a"), sub("b", "https://github.com/o/b")
        self.kept(a, time.time() - 60, vuln_status=connector.VULN_WAITING)
        t = connector.Target("b", b["address"], {})
        self.c.store.save(t.key, {"commit": "c1", "at": time.time() - 60, "vulns_on": False,
                                  "vuln_status": connector.VULN_WAITING, "waiting_on": "/shared/rejected"})
        self.c.start({"subscriptions": [a, b]})
        self.assertEqual(self.c.targets["a"].waiting_on, "")  # kept by 1.2.6: no folder
        self.assertEqual(self.c.targets["b"].waiting_on, "/shared/rejected")


if __name__ == "__main__":
    unittest.main()
