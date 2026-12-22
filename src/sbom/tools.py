"""Where the bundled programs are, and how one is run: in its own process
group, with a time limit, stopped when the connection stops, its output kept
within bounds."""

import os
import signal
import subprocess
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS = os.path.join(ROOT, "tools")

OUTPUT_KEPT = 1 << 20  # bytes of a program's standard output kept
ERRORS_KEPT = 64 << 10  # bytes of its standard error kept (the end)


def tool(*parts):
    return os.path.join(TOOLS, *parts)


SYFT = tool("syft")
GRYPE = tool("grype")
FETCH = tool("otdots-fetch")
AIBOMGEN = tool("aibomgen-cli")
JAVA = tool("jre", "bin", "java")
PYTHON = tool("bin", "python3")


class Stopped(Exception):
    """The connection stopped, or a newer request replaced this work."""


class ToolFailed(Exception):
    def __init__(self, words, stderr=b"", stdout=b""):
        Exception.__init__(self, words)
        self.stderr, self.stdout = stderr, stdout


class Cancel:
    """Set when the work in hand must end: stop, or the target removed."""

    def __init__(self):
        self._ev = threading.Event()
        self.why = ""

    def set(self, why):
        self.why = why
        self._ev.set()

    def is_set(self):
        return self._ev.is_set()

    def check(self):
        if self._ev.is_set():
            raise Stopped(self.why)


def _drain(pipe, keep, tail, out):
    buf = bytearray()
    while True:
        chunk = pipe.read(65536)
        if not chunk:
            break
        buf += chunk
        if len(buf) > keep:
            if tail:
                del buf[:len(buf) - keep]
            else:
                del buf[keep:]
    out.append(bytes(buf))


def run(args, timeout, cancel=None, cwd=None, env=None, what=None):
    """Run args; return (stdout, stderr). A non-zero exit raises ToolFailed
    with the last line of standard error; the time limit and a cancel end the
    program and every process it started. (An edge's filter refuses setsid
    and setpgid, so the tree is found through /proc, not a process group.)"""
    what = what or os.path.basename(args[0])
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    p = subprocess.Popen(args, cwd=cwd, env=full_env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = [], []
    readers = [threading.Thread(target=_drain, args=(p.stdout, OUTPUT_KEPT, False, out), daemon=True),
               threading.Thread(target=_drain, args=(p.stderr, ERRORS_KEPT, True, err), daemon=True)]
    for t in readers:
        t.start()
    deadline = time.monotonic() + timeout
    ended = None
    while True:
        try:
            p.wait(0.5)
            break
        except subprocess.TimeoutExpired:
            pass
        if cancel is not None and cancel.is_set():
            ended = "stopped"
        elif time.monotonic() > deadline:
            ended = "timeout"
        if ended:
            _kill(p)
            break
    for t in readers:
        t.join(10)
    for pipe in (p.stdout, p.stderr):
        try:
            pipe.close()
        except OSError:
            pass
    stdout = out[0] if out else b""
    stderr = err[0] if err else b""
    if ended == "stopped":
        raise Stopped(cancel.why)
    if ended == "timeout":
        raise ToolFailed("%s did not finish within %d seconds" % (what, timeout), stderr)
    if p.returncode != 0:
        raise ToolFailed("%s failed: %s" % (what, last_line(stderr) or "exit status %d" % p.returncode), stderr,
                         stdout)
    return stdout, stderr


def _descendants(pid):
    """Every process below pid, children first found (read from /proc)."""
    out, todo = [], [pid]
    while todo:
        cur = todo.pop()
        try:
            tasks = os.listdir("/proc/%d/task" % cur)
        except OSError:
            continue
        for t in tasks:
            try:
                with open("/proc/%d/task/%s/children" % (cur, t)) as fh:
                    kids = [int(k) for k in fh.read().split()]
            except (OSError, ValueError):
                continue
            out += kids
            todo += kids
    return out


def _signal_tree(p, sig):
    # Stop the parent first so that it starts no more, then everything below.
    try:
        os.kill(p.pid, signal.SIGSTOP)
    except OSError:
        pass
    for pid in [p.pid] + _descendants(p.pid):
        try:
            os.kill(pid, sig)
        except OSError:
            pass
    if sig != signal.SIGKILL:
        try:
            os.kill(p.pid, signal.SIGCONT)
        except OSError:
            pass


def _kill(p):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if p.poll() is not None:
            return
        _signal_tree(p, sig)
        try:
            p.wait(5)
            return
        except subprocess.TimeoutExpired:
            continue


ANSI = None


def last_line(b):
    import re
    global ANSI
    if ANSI is None:
        ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
    text = ANSI.sub("", b.decode("utf-8", "replace"))
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return lines[-1][:400] if lines else ""
