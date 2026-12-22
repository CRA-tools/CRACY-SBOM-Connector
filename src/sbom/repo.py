"""A repository scan's own rules (the built-in Syft connection's reposcan,
kept): the readers Syft runs on a clone, the duplicates and noise they add
that are dropped, and the libraries a repository carries without a package
list (its git submodules, and folders copied into external/ or third_party/),
which are added as packages of their own and never matched against the
vulnerability database (a name made up from a folder would match unrelated
advisories)."""

import hashlib
import json
import os
import posixpath
import re
import stat
from urllib.parse import quote, quote_plus, urlsplit

# Syft's folder readers, plus the "installed" readers it keeps for images, but
# ruby-installed-gemspec-cataloger (ruby-gemspec-cataloger reads the same files).
SYFT_ARGS = ["--override-default-catalogers", "directory,installed,file",
             "--select-catalogers", "-ruby-installed-gemspec-cataloger"]

JS_READER = "javascript-package-cataloger"
INSTALLED_ONLY = {"php-composer-installed-cataloger", JS_READER,
                  "conan-info-cataloger", "bitnami-cataloger"}

SUBMODULE = "git-submodule"
COPIED = "copied-library"
SUBMODULE_READER = "otdots-git-submodule-reader"
COPIED_READER = "otdots-copied-folder-reader"
NOT_MATCHED = {SUBMODULE, COPIED}

HOLDERS = {"external", "lib-external", "extern", "third_party", "third-party", "thirdparty", "3rdparty"}
MAX_COPIED = 500
MAX_TAG_LOOKUPS = 100


def _paths(a):
    return ["/" + (l.get("path") or "").lstrip("/") for l in a.get("locations") or []]


def _key(a):
    return "%s|%s|%s" % (a.get("type", ""), a.get("name", ""), a.get("version", ""))


def _project_dir(found_by, p):
    if found_by == "php-composer-installed-cataloger":
        if not p.endswith("/vendor/composer/installed.json"):
            return None
        return posixpath.dirname(posixpath.dirname(posixpath.dirname(p)))
    if found_by == JS_READER:
        i = p.find("/node_modules/")
        if i < 0:
            return None
        return "/" if i == 0 else p[:i]
    return None


def trim(doc):
    """Drop, in place, what the installed-only readers found that is noise:
    a package.json outside node_modules/ (the repository's own project), or a
    library a lock file in the same project folder already listed."""
    arts = doc.get("artifacts") or []
    reported = set()
    for a in arts:
        if a.get("foundBy") in INSTALLED_ONLY:
            continue
        for p in _paths(a):
            reported.add(_key(a) + "|" + posixpath.dirname(p))
    unwanted = set()
    for a in arts:
        fb = a.get("foundBy")
        if fb not in INSTALLED_ONLY:
            continue
        paths = _paths(a)
        if fb == JS_READER and not any("/node_modules/" in p for p in paths):
            unwanted.add(a.get("id"))
            continue
        for p in paths:
            d = _project_dir(fb, p)
            if d is not None and _key(a) + "|" + d in reported:
                unwanted.add(a.get("id"))
                break
    if not unwanted:
        return
    doc["artifacts"] = [a for a in arts if a.get("id") not in unwanted]
    doc["artifactRelationships"] = [r for r in doc.get("artifactRelationships") or []
                                    if r.get("parent") not in unwanted and r.get("child") not in unwanted]


def _pkg_id(kind, name, version, location):
    h = hashlib.sha256(("%s\x00%s\x00%s\x00%s" % (kind, name, version, location)).encode()).hexdigest()
    return h[:16]


def _package(kind, reader, name, version, location, purl=""):
    return {"id": _pkg_id(kind, name, version, location), "name": name, "version": version,
            "type": kind, "foundBy": reader, "locations": [{"path": location}],
            "licenses": [], "language": "", "purl": purl}


_VERSION_TAG = re.compile(r"^[vV]?[0-9]+(\.[0-9]+)*([-+._][0-9A-Za-z.+_-]*)?$")


def pick_tag(tags):
    """One tag of a commit: a version-shaped one first, then the shortest,
    then the first by name."""
    if not tags:
        return ""
    return sorted(tags, key=lambda t: (not _VERSION_TAG.match(t), len(t), t))[0]


def submodule_identity(path, commit, url, tag):
    version = tag or commit
    try:
        u = urlsplit(url) if url else None
    except ValueError:
        u = None
    if not url or u is None or not u.hostname:
        base = posixpath.basename(path.rstrip("/"))
        if base in ("", ".", "/"):
            return "", "", ""
        return base, commit, "pkg:generic/%s@%s" % (quote(base, safe=""), commit)
    vcs = "git+" + url + ("@" + commit if tag else "")
    p = u.path.strip("/")
    name = u.netloc + "/" + p
    parts = p.split("/")
    at = "@" + quote(version, safe="")
    if u.hostname == "github.com" and len(parts) == 2:
        purl = "pkg:github/%s/%s%s" % (quote(parts[0], safe=""), quote(parts[1], safe=""), at)
        if tag:
            purl += "?vcs_url=" + quote_plus(vcs)
        return name, version, purl
    return name, version, "pkg:generic/%s%s?vcs_url=%s" % (quote(parts[-1], safe=""), at, quote_plus(vcs))


def submodule_packages(subs):
    out = []
    for s in subs:
        name, version, purl = submodule_identity(s.get("path", ""), s.get("commit", ""),
                                                 s.get("url", ""), s.get("tag", ""))
        if name:
            out.append(_package(SUBMODULE, SUBMODULE_READER, name, version, "/" + s["path"], purl))
    return out


def _letters(s):
    return "".join(c for c in s.lower() if c.isalnum())


_MAJOR = re.compile(r"^v[0-9]+$")


def same_library(pkg_name, folder):
    last = pkg_name.rsplit(":", 1)[-1]
    parts = last.strip("/").split("/")
    last = parts[-1]
    if len(parts) > 1 and _MAJOR.match(last):
        last = parts[-2]
    want = _letters(folder)
    return want != "" and _letters(last) == want


MAX_VERSION_FILE = 256 << 10
_VERSION_VALUE = re.compile(r"^[vV]?[0-9][0-9A-Za-z.+_~-]{0,62}$")
_PROPS = re.compile(r"(?m)^\s*version\s*=\s*(\S+)\s*$")
_QUOTED = re.compile(r"""(?m)^\s*version\s*=\s*["']([^"'\r\n]+)["']""")
_SETUP_PY = re.compile(r"""\bversion\s*=\s*["']([^"'\r\n]+)["']""")
_MANIFEST = re.compile(r"""\bmetadata\s*\([^)]*\bversion\s*=\s*["']([^"'\r\n]+)["']""")
_DUNDER = re.compile(r"""(?m)^__version__\s*=\s*["']([^"'\r\n]+)["']""")
_CMAKE = re.compile(r"(?is)\bproject\s*\([^)]*\bVERSION\s+([0-9][0-9A-Za-z.+_~-]*)")


def _json_version(s):
    try:
        v = json.loads(s).get("version")
    except (ValueError, AttributeError):
        return ""
    return v if isinstance(v, str) else ""


def _match(rx):
    def read(s):
        m = rx.search(s)
        return m.group(1) if m else ""
    return read


def _first_line(s):
    return s.split("\n", 1)[0].strip()


def folder_version(d, name):
    """The version a copied folder states in its own version file, and that
    file's name; ("", "") when none does."""
    readers = [("package.json", _json_version), ("library.json", _json_version),
               ("library.properties", _match(_PROPS)), ("pyproject.toml", _match(_QUOTED)),
               ("setup.cfg", _match(_PROPS)), ("setup.py", _match(_SETUP_PY)),
               ("manifest.py", _match(_MANIFEST)), ("VERSION", _first_line),
               ("version.txt", _first_line), ("__init__.py", _match(_DUNDER)),
               (name + ".py", _match(_DUNDER)), ("version.py", _match(_DUNDER)),
               ("_version.py", _match(_DUNDER)), ("CMakeLists.txt", _match(_CMAKE))]
    for f, read in readers:
        p = os.path.join(d, f)
        try:
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_VERSION_FILE:
                continue
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                s = fh.read(MAX_VERSION_FILE)
        except OSError:
            continue
        v = read(s).strip()
        if _VERSION_VALUE.match(v):
            return v, f
    return "", ""


def _holds_a_file(d):
    for _root, _dirs, files in os.walk(d):
        for f in files:
            try:
                if stat.S_ISREG(os.lstat(os.path.join(_root, f)).st_mode):
                    return True
            except OSError:
                pass
    return False


def copied_packages(doc, tree, subs):
    """One package per folder directly inside a holder folder (external/,
    third_party/, ...) anywhere in the clone, but one that is or holds a
    submodule, whose library Syft already found inside it, that holds no
    file, or that is a link."""
    submodule = {"/" + s["path"] for s in subs}
    listed = []
    for a in doc.get("artifacts") or []:
        if a.get("type") in ("github-action", "github-action-workflow", SUBMODULE):
            continue
        for p in _paths(a):
            listed.append((p, a.get("name", "")))

    def has_listed(folder):
        name = posixpath.basename(folder)
        if any(at.startswith(folder + "/") and same_library(n, name) for at, n in listed):
            return True
        return any(sm.startswith(folder + "/") for sm in submodule)

    out = []
    for root, dirs, _files in os.walk(tree):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules"))
        if root == tree or os.path.basename(root).lower() not in HOLDERS:
            continue
        for c in list(dirs):
            if len(out) >= MAX_COPIED:
                return out
            full = os.path.join(root, c)
            if c.startswith(".") or os.path.islink(full):
                continue
            folder = "/" + os.path.relpath(full, tree).replace(os.sep, "/")
            if folder in submodule or has_listed(folder) or not _holds_a_file(full):
                continue
            version, src = folder_version(full, c)
            at = folder + "/" + src if src else folder
            out.append(_package(COPIED, COPIED_READER, c, version, at))
    return out
