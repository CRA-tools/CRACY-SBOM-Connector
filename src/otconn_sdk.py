"""otconn_sdk: the OtDots connector contract (contract 1) for Python.

Written into this repository by `otconn new`, standard library only, so the
package carries the SDK it was tested with and an edge installs nothing.

A connector is a class whose methods are the operations it declares in
connector.json: init, start, stop, test, browse, read, write, action,
health. Each takes the request's args (a dict) and returns its
result (a dict). An exception is the request's error, in its words. The host
sends one request at a time and waits for its answer.

    from otconn_sdk import Connector, run

    class MyConnector(Connector):
        def read(self, args):
            return {"values": [...]}

    run(MyConnector())
"""

import json
import os
import sys
import threading
import time

__all__ = ["Connector", "run"]

CONTRACT_FD_ENV = "OTCONN_CONTRACT_FD"
MAX_LINE = 4 * 1024 * 1024


class Connector:
    """The operations a connector answers. Override those it declares."""

    #: Set by run(): send(event) writes one event (values, rows, link, log).
    send = None

    def init(self, args):
        return {}

    def start(self, args):
        return {}

    def stop(self, args):
        return {}

    def health(self, args):
        return {}

    def log(self, message, level="info"):
        """A line in the connection's log, marked [connector]."""
        self.send({"event": "log", "level": level, "message": str(message)})

    def link(self, connected, reason=""):
        """The connection's Connected/Disconnected and its reason."""
        self.send({"event": "link",
                   "state": "connected" if connected else "disconnected",
                   "reason": str(reason)})

    def values(self, items):
        """Values pushed without a read: [{address, value, timestamp?, quality?}]."""
        self.send({"event": "values", "items": list(items)})

    def rows(self, target, output, rows):
        """Rows of a stream target's output: [{column: value}].

        sbom-connector addition (not in the otconn sample yet): the contract's
        `rows` event (design §2), for a connector whose address is a stream.
        """
        self.send({"event": "rows", "target": str(target), "output": str(output),
                   "rows": list(rows)})


def now_ms():
    """The time now, as the contract's epoch milliseconds."""
    return int(time.time() * 1000)


def run(connector, fd=None):
    """Answer the host's requests until it sends stop or closes the socket."""
    if fd is None:
        fd = int(os.environ[CONTRACT_FD_ENV])
    stream = os.fdopen(fd, "r+b", buffering=0)

    # sbom-connector change: events may come from worker threads (a scan runs
    # in the background after its action is answered), so one lock keeps
    # every line whole, and a short write of the unbuffered stream is retried.
    lock = threading.Lock()

    def send(obj):
        data = memoryview((json.dumps(obj, separators=(",", ":")) + "\n").encode())
        with lock:
            while data:
                n = stream.write(data)
                data = data[n:]

    connector.send = send
    buf = b""
    while True:
        while b"\n" not in buf:
            if len(buf) > MAX_LINE:
                return
            chunk = stream.read(65536)
            if not chunk:
                return
            buf += chunk
        line, buf = buf.split(b"\n", 1)
        if not line.strip():
            continue
        req = json.loads(line)
        op = req.get("op", "")
        rid = req.get("id")
        method = getattr(connector, op, None) if not op.startswith("_") else None
        if op not in _OPS or method is None:
            send({"id": rid, "ok": False, "error": "%s is not an operation this connector answers" % op})
            continue
        try:
            result = method(req.get("args") or {})
            send({"id": rid, "ok": True, "result": {} if result is None else result})
        except Exception as exc:  # the request's error, in its words
            send({"id": rid, "ok": False, "error": str(exc) or exc.__class__.__name__})
        if op == "stop":
            return


_OPS = {"init", "start", "stop", "test", "browse", "read", "write",
        "action", "health"}
