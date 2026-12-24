"""A pyproject.toml-only repository (otdots-ent CC-132, 1.2.11; 1.2.12: direct URL dependencies
refused, a file PyPI answered told from an unreachable PyPI, a re-match; 1.2.13: the check
under uv's limits, its bare "://" and "file:" entries): when the step
runs, uv's arguments, the file written beside (never inside) the checkout, the
label and the reader in the rows and the stored list, the scan's words when
it cannot resolve, and the Python usage analyser running on such a repo."""

import copy
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from sbom import connector, pyresolve, repo, scan, tools  # noqa: E402

import test_rows  # noqa: E402

URL = "https://github.com/otdots-qa/pyproject-only"
PYPROJECT = '[project]\nname = "x"\nversion = "1"\ndependencies = ["numpy>=1.20"]\n'
RESOLVED = {"artifacts": [
    {"id": "r1", "name": "numpy", "version": "2.3.1", "type": "python", "language": "python",
     "locations": [{"path": "/requirements.lock.txt", "accessPath": "/requirements.lock.txt"}],
     "purl": "pkg:pypi/numpy@2.3.1", "foundBy": "python-package-cataloger"}],
    "artifactRelationships": []}


def _touch(d, name, text=""):
    p = os.path.join(d, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(text)
    return p


def uv_fails(e):
    """tools.run where the direct URL check finds none and uv raises e."""
    def run(args, *a, **kw):
        if args[0] == pyresolve.PYTHON:
            return b"[]\n", b""
        raise e
    return run


class Wanted(unittest.TestCase):
    def setUp(self):
        self.tree = tempfile.mkdtemp(prefix="sbom-pyres-")
        self.addCleanup(shutil.rmtree, self.tree, True)

    def test_a_pyproject_alone_is_resolved(self):
        _touch(self.tree, "pyproject.toml", PYPROJECT)
        self.assertTrue(pyresolve.wanted(self.tree))

    def test_each_lock_file_at_the_top_turns_it_off(self):
        for lock in ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml", "pylock.dev.toml",
                     "requirements.txt", "requirements-dev.txt", "dev-requirements.txt", "docs-requirements.txt"):
            with self.subTest(lock=lock):
                tree = tempfile.mkdtemp(dir=self.tree)
                _touch(tree, "pyproject.toml", PYPROJECT)
                _touch(tree, lock)
                self.assertFalse(pyresolve.wanted(tree))

    def test_a_lock_file_in_a_sub_folder_does_not_count(self):
        _touch(self.tree, "pyproject.toml", PYPROJECT)
        _touch(self.tree, "docs/requirements.txt")
        _touch(self.tree, "sub/uv.lock")
        self.assertTrue(pyresolve.wanted(self.tree))

    def test_a_pyproject_only_in_a_sub_folder_or_none_is_not_resolved(self):
        self.assertFalse(pyresolve.wanted(self.tree))
        _touch(self.tree, "pkg/pyproject.toml", PYPROJECT)
        self.assertFalse(pyresolve.wanted(self.tree))

    def test_a_linked_pyproject_is_not_resolved(self):
        target = _touch(self.tree, "elsewhere.toml", PYPROJECT)
        os.symlink(target, os.path.join(self.tree, "pyproject.toml"))
        self.assertFalse(pyresolve.wanted(self.tree))


class Resolve(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="sbom-pyres-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.tree = os.path.join(self.root, "tree")
        os.mkdir(self.tree)
        _touch(self.tree, "pyproject.toml", PYPROJECT)
        self.calls = []

    def fake_uv(self, args, timeout, cancel=None, cwd=None, env=None, what=None):
        if args[0] == pyresolve.PYTHON:  # the direct URL check: none
            self.check_timeout = timeout
            return b"[]\n", b""
        self.calls.append({"args": args, "timeout": timeout, "cwd": cwd, "env": env})
        _touch(os.path.dirname(args[args.index("-o") + 1]), pyresolve.OUT, "numpy==2.3.1\n")
        return b"", b""

    def fake_syft(self, folder, out, timeout, cancel):
        self.syft_read = folder
        return dict(RESOLVED)

    def test_uv_writes_beside_the_checkout_and_syft_reads_that_folder(self):
        with mock.patch.object(tools, "run", side_effect=self.fake_uv):
            arts, words = pyresolve.resolve(self.tree, self.root, 600, tools.Cancel(), self.fake_syft)
        call = self.calls[0]
        args = call["args"]
        self.assertEqual(args[:4], [pyresolve.UV, "pip", "compile", os.path.join(self.tree, "pyproject.toml")])
        out = args[args.index("-o") + 1]
        self.assertEqual(out, os.path.join(self.root, pyresolve.FOLDER, pyresolve.OUT))
        self.assertFalse(out.startswith(self.tree + os.sep))
        self.assertEqual(sorted(os.listdir(self.tree)), ["pyproject.toml"])  # nothing written in the checkout
        for flag in ("--no-build", "--no-sources", "--no-python-downloads"):
            self.assertIn(flag, args)
        self.assertEqual(args[args.index("--python") + 1], pyresolve.PYTHON)
        self.assertEqual(args[args.index("--python-version") + 1], "3.13")
        self.assertEqual(args[args.index("--python-platform") + 1], "x86_64-unknown-linux-gnu")
        self.assertEqual(call["env"]["UV_NO_CONFIG"], "1")
        self.assertEqual(call["env"]["UV_PYTHON_DOWNLOADS"], "never")
        self.assertTrue(call["env"]["UV_CACHE_DIR"].startswith(self.root + os.sep))
        self.assertEqual(call["cwd"], os.path.join(self.root, pyresolve.FOLDER))
        self.assertEqual(call["timeout"], 120)
        self.assertEqual(self.syft_read, os.path.join(self.root, pyresolve.FOLDER))
        self.assertEqual([(a["name"], a["foundBy"], a["locations"][0]["path"]) for a in arts],
                         [("numpy", pyresolve.READER, pyresolve.LABEL)])
        self.assertTrue(words.startswith("1 Python packages resolved from pyproject.toml, not locked by the repository"))
        for w in ("sent to PyPI", "Python 3.13 on Linux x86_64", "CUDA"):
            self.assertIn(w, words)

    def test_a_lower_scan_limit_is_uvs_limit(self):
        with mock.patch.object(tools, "run", side_effect=self.fake_uv):
            pyresolve.resolve(self.tree, self.root, 45, tools.Cancel(), self.fake_syft)
        self.assertEqual(self.calls[0]["timeout"], 45)
        self.assertEqual(self.check_timeout, 45)

    def test_the_direct_url_check_has_uvs_limits(self):  # CC-132: the same limits as uv (1.2.13)
        with mock.patch.object(tools, "run", side_effect=self.fake_uv):
            pyresolve.resolve(self.tree, self.root, 600, tools.Cancel(), self.fake_syft)
        self.assertEqual(self.check_timeout, pyresolve.UV_TIMEOUT)
        self.assertEqual(self.check_timeout, self.calls[0]["timeout"])

    def failing(self, e):
        shutil.rmtree(os.path.join(self.root, pyresolve.FOLDER), True)  # each subtest a fresh scan
        with mock.patch.object(tools, "run", side_effect=uv_fails(e)):
            return pyresolve.resolve(self.tree, self.root, 600, tools.Cancel(), self.fake_syft)

    def test_pypi_unreachable_says_so(self):
        e = tools.ToolFailed("uv failed: Caused by: dns error",
                             b"error: Failed to fetch: `https://pypi.org/simple/numpy/`\n  Caused by: dns error\n")
        self.assertEqual(self.failing(e), ([], "Python packages not resolved from pyproject.toml: PyPI could not be reached"))

    def test_a_request_never_sent_is_unreachable(self):  # 1.2.13's "error sending request" sign, alone (T2033)
        e = tools.ToolFailed("uv failed: Caused by: error sending request for url (https://pypi.org/simple/numpy/)",
                             b"error: Failed to fetch: `https://pypi.org/simple/numpy/`\n"
                             b"  Caused by: error sending request for url (https://pypi.org/simple/numpy/)\n")
        self.assertEqual(self.failing(e), ([], pyresolve.NOT_RESOLVED + pyresolve.UNREACHABLE))

    def test_a_file_pypi_answered_is_not_unreachable(self):
        for err in (b"error: Failed to download `numpy==2.3.1`\n  Caused by: HTTP status client error (404 Not Found) for url (https://files.pythonhosted.org/x.whl)\n",
                    b"error: Failed to download `numpy==2.3.1`\n  Caused by: Hash mismatch for `numpy==2.3.1`\n"):
            with self.subTest(err=err):
                e = tools.ToolFailed("uv failed: " + err.decode().strip().splitlines()[-1].strip(), err)
                self.assertEqual(self.failing(e)[1], pyresolve.NOT_RESOLVED + str(e))

    def test_a_certificate_or_tunnel_failure_is_unreachable(self):
        # each carries only its own words, no other sign of an unreached PyPI (1.2.13)
        for err in (b"error: Failed to fetch: `https://pypi.org/simple/numpy/`\n  Caused by: invalid peer certificate: UnknownIssuer\n",
                    b"error: Failed to fetch: `https://pypi.org/simple/numpy/`\n  Caused by: certificate verify failed\n",
                    b"error: Failed to fetch: `https://pypi.org/simple/numpy/`\n  Caused by: client error (Connect)\n  Caused by: unsuccessful tunnel\n"):
            with self.subTest(err=err):
                self.assertEqual(self.failing(tools.ToolFailed("uv failed", err))[1], pyresolve.NOT_RESOLVED + pyresolve.UNREACHABLE)

    def test_a_refused_resolution_gives_uvs_last_line(self):
        e = tools.ToolFailed("uv failed: hint: numpy was not found", b"x  No solution found\n  hint: numpy was not found\n")
        self.assertEqual(self.failing(e), ([], "Python packages not resolved from pyproject.toml: uv failed: hint: numpy was not found"))

    def test_the_time_limit_says_so(self):
        e = tools.ToolFailed("uv did not finish within 120 seconds")
        self.assertEqual(self.failing(e)[1], "Python packages not resolved from pyproject.toml: uv did not finish within 120 seconds")

    def test_uv_missing_is_said_not_raised(self):
        arts, words = self.failing(FileNotFoundError(2, "No such file or directory", pyresolve.UV))
        self.assertEqual(arts, [])
        self.assertTrue(words.startswith(pyresolve.NOT_RESOLVED))

    def test_a_stop_still_stops(self):
        with self.assertRaises(tools.Stopped):
            self.failing(tools.Stopped("stopped"))


@unittest.skipUnless(sys.version_info >= (3, 11), "the check needs tomllib (the package's CPython 3.13 has it)")
class DirectUrls(unittest.TestCase):
    """The check run for real by this Python in the bundled CPython's place;
    uv must never run when it refuses."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="sbom-pyres-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.tree = os.path.join(self.root, "tree")
        p = mock.patch.object(pyresolve, "PYTHON", sys.executable)
        p.start()
        self.addCleanup(p.stop)

    def resolve(self, text):
        shutil.rmtree(self.tree, True)
        _touch(self.tree, "pyproject.toml", text)
        real = tools.run
        uv = mock.Mock(side_effect=AssertionError("uv ran"))

        def run(args, *a, **kw):
            return real(args, *a, **kw) if args[0] == sys.executable else uv(args)
        with mock.patch.object(tools, "run", side_effect=run):
            return pyresolve.resolve(self.tree, self.root, 60, tools.Cancel(), None)

    def test_a_direct_url_dependency_is_refused_before_uv_runs(self):
        deps = ('"numpy>=1.20", "evil @ https://example.com/evil-1-py3-none-any.whl", '
                '"Repo[x] @ git+https://example.com/r.git ; python_version > \'3\'", "loc@file:///tmp/x", '
                # no "name @": the check's "://" and bare "file:" branches (1.2.13)
                '"https://example.com/bare-1-py3-none-any.whl", " file:../sibling"')
        arts, words = self.resolve('[project]\nname = "x"\nversion = "1"\ndependencies = [%s]\n' % deps)
        self.assertEqual((arts, words), ([], pyresolve.NOT_RESOLVED + pyresolve.DIRECT_URLS
                                         + "evil, Repo, loc, https://example.com/bare-1-py3-none-any.whl, file:../sibling"))
        self.assertFalse(os.path.exists(os.path.join(self.root, pyresolve.FOLDER)))

    def test_plain_names_pass_the_check(self):
        _touch(self.tree, "pyproject.toml", PYPROJECT.replace('"numpy>=1.20"', '"numpy>=1.20", "a[b]>=1 ; python_version >= \'3.8\'"'))
        self.assertEqual(pyresolve.direct_urls(os.path.join(self.tree, "pyproject.toml"), 60, tools.Cancel()), [])

    def test_an_unreadable_pyproject_is_said_and_uv_never_runs(self):
        arts, words = self.resolve("[project\nname = ")
        self.assertEqual(arts, [])
        self.assertTrue(words.startswith(pyresolve.NOT_RESOLVED + pyresolve.UNREADABLE), words)


class InTheScan(unittest.TestCase):
    """The connector's repository scan with uv and Syft faked."""

    def setUp(self):
        self.state = tempfile.mkdtemp(prefix="sbom-pyres-scan-")
        self.events, self.cond = [], threading.Condition()
        self.c = connector.SbomConnector()
        self.c.rows = self._rows
        self.c.log = lambda message, level="info": None
        self.c.link = lambda connected, reason="": None
        self.c.values = lambda items: None  # the database's status: test_vulndb.py
        env = {"OTCONN_DATA_DIR": os.path.join(self.state, "data"), "TMPDIR": os.path.join(self.state, "tmp")}
        with mock.patch.dict(os.environ, env):
            self.c.init({"settings": {"vulnerabilities": False, "timeout_sec": 60}, "state_dir": self.state})
        self.c.collections.start = lambda: False

    def tearDown(self):
        self.c.stop({})
        shutil.rmtree(self.state, ignore_errors=True)

    def _rows(self, target, output, rows):
        with self.cond:
            self.events.append((target, output, rows))
            self.cond.notify_all()

    def scan_rows(self, n=1, wait=20):
        deadline = time.time() + wait
        with self.cond:
            while len(self._scan_rows()) < n and time.time() < deadline:
                self.cond.wait(0.2)
        return self._scan_rows()

    def _scan_rows(self):
        return [r for _, o, rows in self.events if o == "analysers" for r in rows
                if r["analyser"] == "scan" and r["status"] != "scanning"]

    def clone(self, url, token, tree, commit, timeout, cancel):
        _touch(tree, "pyproject.toml", PYPROJECT)
        return {"submodules": []}

    def syft(self, folder, out, timeout, cancel):
        return copy.deepcopy(RESOLVED if folder.endswith(pyresolve.FOLDER) else test_rows.SYFT)

    def patches(self, resolve=None):
        def fake_run(args, timeout, cancel=None, cwd=None, env=None, what=None):
            if args[0] == pyresolve.PYTHON:
                return b"[]\n", b""
            _touch(cwd, pyresolve.OUT, "numpy==2.3.1\n")
            return b"", b""
        ps = [mock.patch.object(scan, "head", return_value="c0ffee"),
              mock.patch.object(scan, "clone", side_effect=self.clone),
              mock.patch.object(scan, "syft_repository", side_effect=self.syft),
              mock.patch.object(repo, "submodule_packages", return_value=[]),
              mock.patch.object(tools, "run", side_effect=fake_run)]
        if resolve is not None:
            ps.append(mock.patch.object(pyresolve, "resolve", side_effect=resolve))
        return ps

    def run_with(self, patches, fn):
        for p in patches:
            p.start()
        try:
            return fn()
        finally:
            for p in patches:
                p.stop()

    def start(self, url=URL, url_type="repository"):
        self.c.start({"subscriptions": [{"target": "t1", "kind": "stream", "secrets": {},
                                          "address": {"url": url, "url_type": url_type, "poll_interval_sec": 0}}]})

    def test_resolved_packages_are_labelled_kept_and_said(self):
        def go():
            self.start()
            return self.scan_rows()
        rows = self.run_with(self.patches(), go)
        self.assertEqual(rows[0]["status"], "ok")
        self.assertIn("1 Python packages resolved from pyproject.toml, not locked by the repository", rows[0]["words"])
        pkgs = [r for _, o, rs in self.events if o == "packages" for r in rs]
        numpy = [p for p in pkgs if p["name"] == "numpy"]
        self.assertEqual([p["location"] for p in numpy], [pyresolve.LABEL])
        self.assertIn("requests", [p["name"] for p in pkgs])  # the checkout's own packages stay
        t = self.c.targets["t1"]
        doc, _ = self.c.store.get_sbom(t.key, "c0ffee")  # what a re-match and the analysers read
        kept = [a for a in doc["artifacts"] if a["name"] == "numpy"]
        self.assertEqual([(a["foundBy"], a["locations"][0]["path"]) for a in kept], [(pyresolve.READER, pyresolve.LABEL)])
        # A scan that keeps the result says the same words again.
        n = len(self._scan_rows())
        self.run_with(self.patches(), lambda: self.c._scan(t, False))
        again = self.scan_rows(n + 1)
        self.assertEqual(again[-1]["words"], rows[0]["words"])
        # A re-match (the stored list matched again, here because its vulnerability status changed) says them too.
        state = self.c.store.load(t.key)
        state["vuln_status"] = "changed"
        self.c.store.save(t.key, state)
        t.cancel = tools.Cancel()  # the scan worker's, which the earlier scan has let go
        n = len(self._scan_rows())
        self.run_with(self.patches(), lambda: self.c._scan(t, False))
        rematch = self.scan_rows(n + 1)
        self.assertEqual(rematch[-1]["words"], rows[0]["words"])
        meta = [r for _, o, rs in self.events if o == "metadata" for r in rs]
        self.assertEqual(meta[-1]["scan_type"], connector.SCAN_REMATCH)

    def test_pypi_unreachable_leaves_the_scan_ok_with_its_words(self):
        def go():
            self.start()
            return self.scan_rows()
        unreachable = tools.ToolFailed("uv failed", b"error: Failed to fetch: `https://pypi.org/simple/numpy/`\n  Caused by: dns error")
        ps = self.patches()
        ps[-1] = mock.patch.object(tools, "run", side_effect=uv_fails(unreachable))
        rows = self.run_with(ps, go)
        self.assertEqual((rows[0]["status"], rows[0]["words"]),
                         ("ok", "Python packages not resolved from pyproject.toml: PyPI could not be reached"))
        pkgs = [r["name"] for _, o, rs in self.events if o == "packages" for r in rs]
        self.assertNotIn("numpy", pkgs)

    def test_an_image_or_uploaded_document_is_never_resolved(self):
        never = mock.Mock(side_effect=AssertionError("resolved"))
        with mock.patch.object(pyresolve, "resolve", never), mock.patch.object(pyresolve, "wanted", never), \
                mock.patch.object(scan, "syft_image", side_effect=lambda *a: dict(test_rows.SYFT)):
            self.start("alpine:3.20", url_type="image")
            self.assertEqual(self.scan_rows()[0]["status"], "ok")
        folder = os.path.join(self.state, "connector_files", "org1", "conn1")
        path = _touch(folder, "u-1", "{}")
        with mock.patch.object(pyresolve, "resolve", never), mock.patch.object(pyresolve, "wanted", never), \
                mock.patch.object(scan, "syft_convert", side_effect=lambda *a: dict(test_rows.SYFT)):
            self.c.start({"subscriptions": [{"target": "s1", "kind": "stream", "secrets": {}, "address": {
                "url_type": "sbom", "poll_interval_sec": 0,
                "document": {"path": path, "name": "bom.json", "size": 2, "sha256": "00"}}}]})
            self.assertEqual(self.scan_rows(2)[-1]["status"], "ok")
        never.assert_not_called()

    def test_python_usage_runs_on_the_resolved_packages(self):
        doc = {"artifacts": pyresolve.label(RESOLVED)}
        t = connector.Target("t1", {"url": URL, "url_type": "repository", "python_usage": True}, {})
        tree = tempfile.mkdtemp(dir=self.state)
        work = tempfile.mkdtemp(dir=self.state)
        seen = {}

        def fake_run(job):
            seen["packages"] = job.packages
            res = mock.Mock(outputs={}, words="checked", models=0, findings=0, packages=len(job.packages))
            res.incomplete.return_value = False
            return res
        with mock.patch.object(connector.SbomConnector, "_program", staticmethod(lambda a: tree)), \
                mock.patch.dict(connector.an.RUN, {connector.an.PYTHON_USAGE: fake_run}):
            row = self.c._run_one(t, connector.an.PYTHON_USAGE, "c0ffee", doc, tree, {}, tools.Cancel(), work, 60, "sx")
        self.assertNotEqual(row["words"], connector.an.W_NO_PYTHON)
        self.assertEqual(row["status"], "ok", row["words"])
        self.assertEqual([p["name"] for p in seen["packages"]], ["numpy"])


if __name__ == "__main__":
    unittest.main()
