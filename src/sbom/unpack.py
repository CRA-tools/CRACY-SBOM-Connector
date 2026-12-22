"""Ansible's collections, unpacked once per runtime and once per version (CC-77).

The package format refuses links and caps its entries, so the collections ship
as one zip. `start` comes more than once (an address change, a restart) and the
state folder survives a restart, so:
- one unpack thread per runtime: `start()` starts it the first time only;
- one folder per connector version, in the state folder's cache, beside
  `data/` (the built-in trial empties OTCONN_DATA_DIR every day);
- through `.unpacking`, emptied first (a runtime ended mid-unpack leaves one),
  renamed into place when complete;
- skipped when this version's folder is there; other versions' folders are
  deleted first, since `limits.disk_mb` counts them all.
"""

import json
import os
import shutil
import threading
import zipfile

from . import tools

PARTIAL = ".unpacking"


def connector_version():
    with open(os.path.join(tools.ROOT, "connector.json")) as fh:
        return str(json.load(fh)["version"])


class Collections:
    def __init__(self, cache, version, log, archive=None):
        self.parent = os.path.join(cache, "scansible-collections")
        self.dest = os.path.join(self.parent, version)
        self.archive = archive or tools.tool("scansible", "ansible_collections.zip")
        self.log = log
        self._lock = threading.Lock()
        self._thread = None
        self._done = threading.Event()
        self.error = ""

    def start(self):
        """Start the unpack thread, the first time only."""
        with self._lock:
            if self._thread is not None:
                return False
            self._thread = threading.Thread(target=self._run, name="sbom-unpack", daemon=True)
            self._thread.start()
            return True

    def ready(self):
        return self._done.is_set() and not self.error

    def wait(self, cancel, seconds):
        """The unpacked folder, once ready; refused while still preparing
        after `seconds`, or when the unpack failed."""
        self.start()
        waited = 0.0
        while not self._done.wait(1.0):
            cancel.check()
            waited += 1.0
            if waited >= seconds:
                raise ValueError("Ansible collections are still preparing")
        if self.error:
            raise ValueError("Ansible collections could not be unpacked: " + self.error)
        return self.dest

    def _run(self):
        try:
            self._unpack()
        except (OSError, ValueError, zipfile.BadZipFile) as e:
            self.error = str(e)
            self.log("Ansible collections could not be unpacked: %s" % e, "error")
        finally:
            self._done.set()

    def _unpack(self):
        if os.path.isdir(os.path.join(self.dest, "ansible_collections")):
            return
        os.makedirs(self.parent, exist_ok=True)
        for name in os.listdir(self.parent):
            p = os.path.join(self.parent, name)
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            else:
                os.remove(p)
        tmp = os.path.join(self.parent, PARTIAL)
        os.makedirs(tmp)
        with zipfile.ZipFile(self.archive) as zf:
            for m in zf.infolist():
                name = m.filename
                if name.startswith("/") or ".." in name.split("/"):
                    raise ValueError("the collections archive holds an unsafe path")
            zf.extractall(tmp)
        os.rename(tmp, self.dest)
