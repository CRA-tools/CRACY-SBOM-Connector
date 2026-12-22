"""The Ansible collections' unpack (src/sbom/unpack.py, CC-77): one thread per
runtime, one folder per version, through an emptied temporary folder renamed
into place, other versions' folders deleted first."""

import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from sbom import tools, unpack  # noqa: E402


def make_zip(path, names):
    with zipfile.ZipFile(path, "w") as zf:
        for n in names:
            zf.writestr(n, "x")


class UnpackTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.cache = os.path.join(self.dir, "cache")
        self.zip = os.path.join(self.dir, "c.zip")
        make_zip(self.zip, ["ansible_collections/ns/col/MANIFEST.json"])
        self.logged = []

    def coll(self, version="1.0.0", archive=None):
        return unpack.Collections(self.cache, version, lambda m, lvl="info": self.logged.append(m),
                                  archive=archive or self.zip)

    def test_unpacks_into_the_versions_folder(self):
        c = self.coll()
        dest = c.wait(tools.Cancel(), 30)
        self.assertEqual(dest, os.path.join(self.cache, "scansible-collections", "1.0.0"))
        self.assertTrue(os.path.isfile(os.path.join(dest, "ansible_collections", "ns", "col", "MANIFEST.json")))
        self.assertFalse(os.path.exists(os.path.join(self.cache, "scansible-collections", unpack.PARTIAL)))

    def test_a_second_start_starts_no_other_thread(self):
        c = self.coll()
        self.assertTrue(c.start())
        self.assertFalse(c.start())
        c.wait(tools.Cancel(), 30)
        self.assertFalse(c.start())

    def test_the_versions_folder_there_is_not_unpacked_again(self):
        self.coll().wait(tools.Cancel(), 30)
        marker = os.path.join(self.cache, "scansible-collections", "1.0.0", "kept")
        open(marker, "w").close()
        broken = os.path.join(self.dir, "broken.zip")
        open(broken, "w").write("not a zip")
        c = self.coll(archive=broken)
        c.wait(tools.Cancel(), 30)
        self.assertTrue(os.path.exists(marker))
        self.assertEqual(c.error, "")

    def test_other_versions_and_a_half_done_unpack_are_deleted_first(self):
        parent = os.path.join(self.cache, "scansible-collections")
        for d in ("0.9.0/ansible_collections", unpack.PARTIAL + "/ansible_collections/old"):
            os.makedirs(os.path.join(parent, d))
        open(os.path.join(parent, unpack.PARTIAL, "stale"), "w").close()
        self.coll().wait(tools.Cancel(), 30)
        self.assertEqual(sorted(os.listdir(parent)), ["1.0.0"])
        self.assertFalse(os.path.exists(os.path.join(parent, "1.0.0", "stale")))
        self.assertFalse(os.path.exists(os.path.join(parent, "1.0.0", "ansible_collections", "old")))

    def test_an_unsafe_path_is_refused_and_nothing_put_in_place(self):
        bad = os.path.join(self.dir, "bad.zip")
        make_zip(bad, ["ansible_collections/ok", "../escape"])
        c = self.coll(archive=bad)
        with self.assertRaisesRegex(ValueError, "could not be unpacked: .*unsafe path"):
            c.wait(tools.Cancel(), 30)
        self.assertFalse(os.path.exists(os.path.join(self.cache, "scansible-collections", "1.0.0")))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "escape")))

    def test_a_scan_waits_then_says_still_preparing(self):
        c = self.coll()
        gate = threading.Event()
        c._unpack = gate.wait  # an unpack that has not finished
        with self.assertRaisesRegex(ValueError, "still preparing"):
            c.wait(tools.Cancel(), 1)
        gate.set()
        c._thread.join(5)

    def test_a_cancelled_scan_stops_waiting(self):
        c = self.coll()
        gate = threading.Event()
        c._unpack = gate.wait
        cancel = tools.Cancel()
        cancel.set("stopped")
        with self.assertRaises(tools.Stopped):
            c.wait(cancel, 30)
        gate.set()
        c._thread.join(5)

    def test_the_version_is_the_manifests(self):
        with open(os.path.join(ROOT, "connector.json")) as fh:
            self.assertEqual(unpack.connector_version(), json.load(fh)["version"])


if __name__ == "__main__":
    unittest.main()
