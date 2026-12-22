"""What the connector keeps per target, under OTCONN_DATA_DIR/store/: the
last scan's state (commit, when, the vulnerability database it was matched
with, each analyser's outcome) and the SBOM of each commit, minimised, so a
newer vulnerability database is matched again without a new clone.

The data folder is emptied each day on the built-in trial; then the next
scan is a full one."""

import gzip
import hashlib
import json
import os
import shutil
import time

MAX_SBOM = 64 << 20  # bytes of a minimised SBOM, as JSON; a bigger one is not kept

_KEEP_ARTIFACT = ("id", "name", "version", "type", "foundBy", "locations", "licenses", "language",
                  "cpes", "purl", "metadataType", "metadata", "upstreams")


def minimise(doc):
    """Syft's document without its file catalogue, keeping what Grype and the
    rows need."""
    arts = []
    for a in doc.get("artifacts") or []:
        m = {k: a[k] for k in _KEEP_ARTIFACT if k in a}
        m["locations"] = [{"path": l.get("path", ""), "accessPath": l.get("accessPath", l.get("path", ""))}
                          for l in a.get("locations") or []]
        arts.append(m)
    ids = {a["id"] for a in arts}
    rels = [r for r in doc.get("artifactRelationships") or []
            if r.get("parent") in ids and r.get("child") in ids]
    out = {"artifacts": arts, "artifactRelationships": rels}
    for k in ("source", "distro", "descriptor", "schema"):
        if k in doc:
            out[k] = doc[k]
    return out


class Store:
    def __init__(self, data_dir):
        self.root = os.path.join(data_dir, "store")
        os.makedirs(self.root, exist_ok=True)

    def _dir(self, key):
        return os.path.join(self.root, hashlib.sha256(key.encode()).hexdigest()[:32])

    def load(self, key):
        try:
            with open(os.path.join(self._dir(key), "state.json")) as fh:
                st = json.load(fh)
            return st if st.get("key") == key else None
        except (OSError, ValueError):
            return None

    def save(self, key, state):
        d = self._dir(key)
        os.makedirs(d, exist_ok=True)
        state = dict(state, key=key)
        tmp = os.path.join(d, "state.json.part")
        with open(tmp, "w") as fh:
            json.dump(state, fh)
        os.replace(tmp, os.path.join(d, "state.json"))

    def _sbom_path(self, key, commit):
        safe = "".join(c for c in commit if c.isalnum())[:80] or "image"
        return os.path.join(self._dir(key), "sboms", safe + ".json.gz")

    def put_sbom(self, key, commit, doc, extras):
        """Keep the SBOM of commit; False when it is too big to keep."""
        body = json.dumps({"syft": doc, "extras": extras}, separators=(",", ":")).encode()
        if len(body) > MAX_SBOM:
            return False
        p = self._sbom_path(key, commit)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with gzip.open(p + ".part", "wb", compresslevel=6) as fh:
            fh.write(body)
        os.replace(p + ".part", p)
        return True

    def get_sbom(self, key, commit):
        p = self._sbom_path(key, commit)
        try:
            with gzip.open(p, "rb") as fh:
                d = json.loads(fh.read())
            os.utime(p)
            return d["syft"], d.get("extras") or []
        except (OSError, ValueError, KeyError):
            return None, None

    def put_rows(self, key, output, rows):
        """The rows last published on output, kept to be sent again when the
        connector starts and nothing newer is due."""
        p = os.path.join(self._dir(key), "rows", output + ".json.gz")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with gzip.open(p + ".part", "wb", compresslevel=6) as fh:
            fh.write(json.dumps(rows, separators=(",", ":")).encode())
        os.replace(p + ".part", p)

    def get_rows(self, key, output):
        try:
            with gzip.open(os.path.join(self._dir(key), "rows", output + ".json.gz"), "rb") as fh:
                return json.loads(fh.read())
        except (OSError, ValueError):
            return None

    def prune(self, keys, retain_days, now=None):
        """Drop each target's SBOMs older than retain_days (the current one is
        kept); drop the store of a target no longer held once it is that old,
        or at once when retain_days is 0."""
        now = now or time.time()
        held = {os.path.basename(self._dir(k)) for k in keys}
        limit = retain_days * 86400
        for name in os.listdir(self.root):
            d = os.path.join(self.root, name)
            if not os.path.isdir(d):
                continue
            newest = os.path.getmtime(d)
            sb = os.path.join(d, "sboms")
            files = []
            if os.path.isdir(sb):
                files = sorted((os.path.getmtime(os.path.join(sb, f)), f) for f in os.listdir(sb))
            if files:
                newest = max(newest, files[-1][0])
            if name not in held:
                if retain_days == 0 or now - newest > limit:
                    shutil.rmtree(d, ignore_errors=True)
                continue
            if retain_days > 0:
                for mtime, f in files[:-1]:
                    if now - mtime > limit:
                        try:
                            os.remove(os.path.join(sb, f))
                        except OSError:
                            pass
