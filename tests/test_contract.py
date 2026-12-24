"""bin/connector over the contract, as the host runs it: a socket pair, the
connector's end as fd 3, one JSON request per line."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Contract(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.mkdtemp(prefix="sbom-contract-")
        host, child = socket.socketpair()
        # The host hands its end as fd 3; any number the SDK is told works the same.
        env = {"PATH": "/usr/bin:/bin", "HOME": self.state, "OTCONN_CONTRACT_FD": str(child.fileno()),
               "OTCONN_DATA_DIR": os.path.join(self.state, "data"), "TMPDIR": os.path.join(self.state, "tmp")}
        env.update(self.extra_env())
        os.makedirs(env["TMPDIR"])
        self.proc = subprocess.Popen([os.path.join(ROOT, "bin", "connector")], env=env,
                                     pass_fds=(child.fileno(),))
        child.close()
        self.sock = host
        self.sock.settimeout(60)
        self.file = host.makefile("rwb", buffering=0)
        self.n = 0
        self.events = []

    def tearDown(self):
        try:
            self.call("stop", {})
        except Exception:
            pass
        self.proc.wait(15)
        self.sock.close()
        subprocess.run(["rm", "-rf", self.state])

    def extra_env(self):
        return {}

    def call(self, op, args):
        self.n += 1
        self.file.write((json.dumps({"id": self.n, "op": op, "args": args}) + "\n").encode())
        while True:
            line = self.file.readline()
            if not line:
                raise EOFError("the connector closed the contract")
            msg = json.loads(line)
            if "event" in msg:
                self.events.append(msg)
                continue
            self.assertEqual(msg["id"], self.n)
            return msg

    def init(self):
        r = self.call("init", {"settings": {"timeout_sec": 600, "vulnerabilities": False}, "secrets": {},
                               "state_dir": self.state, "connection": {"name": "t", "xuid": "x"}})
        self.assertTrue(r["ok"], r)

    def test_lifecycle(self):
        self.init()
        self.assertTrue(self.call("health", {})["ok"])
        r = self.call("start", {"subscriptions": [
            {"target": "bad", "kind": "stream", "address": {"url": "http://10.0.0.1/x", "url_type": "repository",
                                                           "poll_interval_sec": 0}, "secrets": {}}]})
        self.assertTrue(r["ok"], r)
        r = self.call("action", {"name": "run_scan", "args": {}, "target": "bad"})
        self.assertFalse(r["ok"])
        r = self.call("action", {"name": "run_scan", "args": {}, "target": "unknown"})
        self.assertFalse(r["ok"])
        self.assertIn("not running", r["error"])
        self.assertFalse(self.call("migrate", {"source_type": "grype"})["ok"])  # not in contract 1 any more
        self.assertFalse(self.call("browse", {"path": ""})["ok"])
        r = self.call("stop", {})
        self.assertTrue(r["ok"])
        self.assertEqual(self.proc.wait(15), 0)
        kinds = {(e["event"], e.get("level")) for e in self.events}
        self.assertIn(("log", "error"), kinds)  # the refused target, named
        self.assertIn(("link", None), kinds)

    @unittest.skipUnless(os.path.exists(os.path.join(ROOT, "tools", "syft")), "tools/ is not built")
    def test_test_op(self):
        self.init()
        r = self.call("test", {})
        self.assertTrue(r["ok"], r)
        self.assertTrue(r["result"]["connected"], r)


class SharedData(Contract):
    """The link on an edge that predates shared data (no OTCONN_SHARED_DIR)
    and on one that has it (CUSTOM-19)."""

    shared = ""

    def extra_env(self):
        return {"OTCONN_SHARED_DIR": self.shared} if self.shared else {}

    def link_after_start(self, vulns):
        r = self.call("init", {"settings": {"vulnerabilities": vulns}, "secrets": {}, "state_dir": self.state,
                               "connection": {"name": "t", "xuid": "x"}})
        self.assertTrue(r["ok"], r)
        self.assertTrue(self.call("start", {"subscriptions": []})["ok"])
        return [e for e in self.events if e["event"] == "link"][-1]

    def test_lifecycle(self):
        pass

    test_test_op = test_lifecycle

    def test_vulnerabilities_on_need_shared_data(self):
        link = self.link_after_start(True)
        if self.shared:  # given before the edge's first copy exists: up
            self.assertEqual(link["state"], "connected", link)
        else:
            self.assertEqual(link["state"], "disconnected")
            self.assertIn("this edge predates shared data", link["reason"])

    def test_the_database_status_is_pushed_with_matching_off_too(self):
        """The SBOM app's Feeds page reads it."""
        self.link_after_start(False)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not any(e["event"] == "values" for e in self.events):
            self.call("health", {})
            time.sleep(0.1)
        items = [i for e in self.events if e["event"] == "values" for i in e["items"]]
        self.assertEqual(len(items), 1, self.events)
        self.assertEqual(items[0]["address"], {"name": "vulnerability-database"})
        got = json.loads(items[0]["value"])
        self.assertEqual((got["built"], got["rows"]), ("", None))
        self.assertIn("waiting for its first copy" if self.shared else "predates shared data", got["reason"])

    def test_vulnerabilities_off_need_no_shared_data(self):
        self.assertEqual(self.link_after_start(False)["state"], "connected")


class SharedDataGiven(SharedData):
    shared = "/nonexistent/connector_shared/otdots.sbom/digest/current"


if __name__ == "__main__":
    unittest.main()
