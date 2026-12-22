"""A repository whose only Python package list is a pyproject.toml (otdots-ent
CC-132): Syft reads no pyproject.toml, so uv resolves its dependencies into a
requirements file in a folder of the scan's work folder beside the checkout
(the analysers copy the checkout and never see it), Syft reads that folder,
and every package it gives is labelled as resolved, not locked by the repo."""

import fnmatch
import json
import os
import shutil
import stat

from . import tools

LABEL = "resolved from pyproject.toml, not locked by the repo"
READER = "otdots-pyproject-resolver"
UV = tools.tool("uv")
PYTHON = tools.tool("python", "bin", "python3.13")
PYTHON_VERSION = "3.13"
PLATFORM = "x86_64-unknown-linux-gnu"  # one target on every edge: the same list
UV_TIMEOUT = 120
FOLDER = "pyproject-resolved"
OUT = "requirements.lock.txt"

# The lock files Syft reads at a project's top (its requirements pattern too).
LOCKS = {"uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml"}
LOCK_PATTERNS = ("pylock.*.toml", "*requirements*.txt")

NOT_RESOLVED = "Python packages not resolved from pyproject.toml: "
UNREACHABLE = "PyPI could not be reached"
# uv's words when it could not connect; a file PyPI answered (an HTTP error, a
# hash that does not match) was reached, so it gives uv's own last line.
_UNREACHABLE_SIGNS = ("error sending request", "dns error", "connection refused", "connection reset",
                      "network is unreachable", "timed out", "network timeout", "invalid peer certificate",
                      "certificate verify failed", "unsuccessful tunnel")
_REACHED_SIGNS = ("http status", "hash mismatch")
DIRECT_URLS = "pyproject.toml names direct URL dependencies, which are not fetched: "
UNREADABLE = "pyproject.toml could not be read: "
# Run by the bundled CPython 3.13 (tomllib), never the edge's own Python: the
# names of [project].dependencies that point at a URL (name @ url, a scheme).
_CHECK = r"""
import json, re, sys, tomllib
with open(sys.argv[1], "rb") as fh:
    deps = tomllib.load(fh).get("project", {}).get("dependencies", [])
ref = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*@")
out = []
for d in deps if isinstance(deps, list) else []:
    if isinstance(d, str) and (ref.match(d) or "://" in d.split(";")[0] or d.strip().startswith("file:")):
        m = ref.match(d)
        out.append(m.group(1) if m else d.strip())
print(json.dumps(out))
"""


def wanted(tree):
    """True when the checkout's top holds a pyproject.toml (a regular file,
    not a link) and none of the lock files Syft reads there."""
    try:
        if not stat.S_ISREG(os.lstat(os.path.join(tree, "pyproject.toml")).st_mode):
            return False
        names = os.listdir(tree)
    except OSError:
        return False
    return not any(n in LOCKS or any(fnmatch.fnmatchcase(n, p) for p in LOCK_PATTERNS) for n in names)


def uv_args(pyproject, out):
    return [UV, "pip", "compile", pyproject, "-o", out, "-q", "--no-header",
            "--no-build", "--no-sources", "--no-python-downloads", "--python", PYTHON,
            "--python-version", PYTHON_VERSION, "--python-platform", PLATFORM]


def uv_env(work):
    return {"UV_NO_CONFIG": "1", "UV_CACHE_DIR": os.path.join(work, "uv-cache"),
            "UV_PYTHON_DOWNLOADS": "never", "UV_NO_PROGRESS": "1"}


def direct_urls(pyproject, timeout, cancel):
    """The dependencies of pyproject that name a URL, read by the bundled
    CPython under uv's own limits (CC-132; 1.2.13); tools.ToolFailed when it
    cannot read the file."""
    out, _ = tools.run([PYTHON, "-I", "-c", _CHECK, pyproject], min(UV_TIMEOUT, timeout), cancel, what="python")
    return json.loads(out.decode("utf-8", "replace") or "[]")


def label(doc):
    """doc's packages (Syft's form) as resolved ones: the label as their
    location, the resolver as their reader, no relationships."""
    arts = []
    for a in doc.get("artifacts") or []:
        a = dict(a, foundBy=READER, locations=[{"path": LABEL, "accessPath": LABEL}])
        arts.append(a)
    return arts


def said(n):
    return ("%d Python packages resolved from pyproject.toml, not locked by the repository; their names "
            "were sent to PyPI; resolved for Python %s on Linux x86_64, so another Python or platform "
            "may resolve others (CUDA packages included)" % (n, PYTHON_VERSION))


def _why(e):
    err = (getattr(e, "stderr", b"") or b"").decode("utf-8", "replace").lower()
    if any(s in err for s in _UNREACHABLE_SIGNS) and not any(s in err for s in _REACHED_SIGNS):
        return UNREACHABLE
    return str(e)


def resolve(tree, work, timeout, cancel, syft):
    """(artifacts, words): the resolved packages labelled, and the scan's words
    about them. A failure gives ([], why), never an exception; a stop still
    stops (tools.Stopped). syft(folder, out, timeout, cancel) is Syft's
    repository reader."""
    folder = os.path.join(work, FOLDER)
    pyproject = os.path.join(tree, "pyproject.toml")
    try:
        urls = direct_urls(pyproject, timeout, cancel)
    except (tools.ToolFailed, OSError, ValueError) as e:
        return [], NOT_RESOLVED + UNREADABLE + str(e)
    if urls:
        return [], NOT_RESOLVED + DIRECT_URLS + ", ".join(urls)
    try:
        os.mkdir(folder)
        tools.run(uv_args(pyproject, os.path.join(folder, OUT)),
                  min(UV_TIMEOUT, timeout), cancel, cwd=folder, env=uv_env(work), what="uv")
        doc = syft(folder, os.path.join(work, "syft-resolved.json"), timeout, cancel)
    except tools.ToolFailed as e:
        return [], NOT_RESOLVED + _why(e)
    except OSError as e:
        return [], NOT_RESOLVED + str(e)
    finally:
        shutil.rmtree(os.path.join(work, "uv-cache"), ignore_errors=True)
    arts = label(doc)
    return arts, said(len(arts))
