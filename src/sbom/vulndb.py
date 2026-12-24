"""Grype's vulnerability database, one read-only copy per edge (OtDots
CUSTOM-19, CC-95): connector.json's `shared_data` names bin/update-db, which
the edge runs outside every organisation with `OTCONN_SHARED_STAGING` to
fill; every connection of this release reads the copy the edge made of it at
`OTCONN_SHARED_DIR` and cannot change it. SBOMs and findings stay in each
connection's own folder. No database is shipped in the package."""

import json
import os
import re
import shutil
import sys
from urllib.parse import quote

try:
    import sqlite3
except ImportError:  # a Python built without it: rows then carry no published_date
    sqlite3 = None
DB_ERRORS = (sqlite3.Error,) if sqlite3 else ()

from . import tools

UPDATE_TIMEOUT = 3300  # the edge stops an updater at 60 minutes
STATUS_TIMEOUT = 60
PREDATES = ("this edge predates shared data: matching vulnerabilities needs an OtDots release whose edges "
            "keep a connector's shared data (CUSTOM-19); until then turn Match vulnerabilities off to scan "
            "without them")


# What 1.0.0 kept per connection in its state folder (about 3.6 GB): its own
# Grype database, the next and old copies and the check stamp. Nothing reads
# them since 1.1.0, and the edge keys the state folder by connection, not by
# version, so init removes them once.
OWN_DB = ("grype-db", "grype-db.next", "grype-db.old", "grype-db.checked")
OLD_IMPORT = "vulndb-import"


def forget_own(state_dir, log=None):
    """Removes 1.0.0's per-connection database from state_dir. An operator's
    vulndb-import/ folder is left alone: it is no longer read, and loading a
    database without internet is now the edge's (README)."""
    for name in OWN_DB:
        p = os.path.join(state_dir, name)
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p, ignore_errors=True)
        elif os.path.lexists(p):
            try:
                os.remove(p)
            except OSError:
                pass
    if log and os.path.isdir(os.path.join(state_dir, OLD_IMPORT)):
        log("%s/ in the connection's state folder is no longer read: the edge loads the shared vulnerability "
            "database (datumedge connector-shared-load); the folder can be deleted" % OLD_IMPORT, "warn")


def env(folder):
    return {"GRYPE_DB_CACHE_DIR": folder, "GRYPE_CHECK_FOR_APP_UPDATE": "false",
            "GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_DB_VALIDATE_AGE": "false"}


def built(folder, grype=None, cancel=None):
    """The build time of the copy in folder; "" when there is none Grype
    will use."""
    if not folder or not os.path.isdir(folder):
        return ""
    try:
        out, _ = tools.run([grype or tools.GRYPE, "db", "status", "-o", "json"], STATUS_TIMEOUT, cancel,
                           env=env(folder), what="grype db status")
        d = json.loads(out)
        return d.get("built", "") if d.get("valid") else ""
    except (tools.ToolFailed, ValueError):
        return ""


def update(staging, grype=None):
    """The updater: downloads Grype's database into the empty staging folder
    the edge gives it; the edge makes it the copy only when this returns."""
    tools.run([grype or tools.GRYPE, "db", "update", "-q"], UPDATE_TIMEOUT, env=env(staging),
              what="downloading Grype's vulnerability database")
    new = built(staging, grype)
    if not new:
        raise tools.ToolFailed("the downloaded vulnerability database is not valid")
    return new


def main(grype=None):
    staging = os.environ.get("OTCONN_SHARED_STAGING", "")
    if not staging or not os.path.isdir(staging):
        sys.stderr.write("OTCONN_SHARED_STAGING is not set: only an edge or otconn test runs this updater\n")
        return 2
    try:
        print("vulnerability database downloaded (built %s)" % update(staging, grype))
    except (tools.ToolFailed, OSError) as e:
        sys.stderr.write("%s\n" % e)
        return 1
    return 0


# Grype's database inside a copy (schema 6), and the most ids one query names
# (SQLite's default limit on bound values is 999 before 3.32).
DB_FILE = os.path.join("6", "vulnerability.db")
IDS_PER_QUERY = 500
DAY = re.compile(r"^\d{4}-\d{2}-\d{2}")


def published_dates(folder, ids):
    """{ID IN CAPITALS: "YYYY-MM-DD"}: the earliest publication day Grype's
    database in folder stores for each of ids (table vulnerability_handles,
    one handle per provider). Read-only and immutable: the copy is the edge's
    and cannot change. Raises OSError or sqlite3.Error when it cannot be
    read."""
    if sqlite3 is None:
        raise OSError("this Python has no sqlite3 module")
    path = os.path.join(folder, DB_FILE)
    if not os.path.isfile(path):
        raise OSError("%s is not in the shared copy" % DB_FILE)
    names = sorted({str(i).upper() for i in ids if i})
    out = {}
    con = sqlite3.connect("file:%s?mode=ro&immutable=1" % quote(path), uri=True)
    try:
        for k in range(0, len(names), IDS_PER_QUERY):
            chunk = names[k:k + IDS_PER_QUERY]
            q = ("SELECT upper(name), min(published_date) FROM vulnerability_handles "
                 "WHERE name COLLATE NOCASE IN (%s) AND published_date IS NOT NULL "
                 "GROUP BY upper(name)" % ",".join("?" * len(chunk)))
            for name, when in con.execute(q, chunk):
                m = DAY.match(str(when or ""))
                if m:
                    out[name] = m.group(0)
    finally:
        con.close()
    return out


def count(folder):
    """How many vulnerability records the copy in folder holds (table
    vulnerability_handles). Raises OSError or sqlite3.Error when it cannot be
    read."""
    if sqlite3 is None:
        raise OSError("this Python has no sqlite3 module")
    path = os.path.join(folder, DB_FILE)
    if not os.path.isfile(path):
        raise OSError("%s is not in the shared copy" % DB_FILE)
    con = sqlite3.connect("file:%s?mode=ro&immutable=1" % quote(path), uri=True)
    try:
        return int(con.execute("SELECT count(*) FROM vulnerability_handles").fetchone()[0])
    finally:
        con.close()


NO_COPY = "the edge is still waiting for its first copy of the vulnerability database"


class SharedDB:
    """The copy a connection reads: Grype opens it afresh at every scan,
    through the edge's `current` link, so a newer copy is used from the next
    scan on. folder is "" on an edge that predates shared data."""

    def __init__(self, folder, grype=None):
        self.folder, self.grype = folder or "", grype or tools.GRYPE

    def predates(self):
        return not self.folder

    def pinned(self):
        """The copy `current` names now, for one scan: its build time and its
        matches then come from the same copy even if the edge swaps in a
        newer one meanwhile."""
        if not self.folder:
            return self
        return SharedDB(os.path.realpath(self.folder), self.grype)

    def built(self, cancel=None):
        return built(self.folder, self.grype, cancel)

    def copy(self):
        """The folder `current` names now when it holds a database file, else
        "": a stat, cheap enough for the worker's every tick."""
        if not self.folder:
            return ""
        real = os.path.realpath(self.folder)
        return real if os.path.isfile(os.path.join(real, DB_FILE)) else ""

    def status(self, cancel=None):
        """{"built", "rows", "reason"} of the copy `current` names now (the
        SBOM app's Feeds page): when Grype says it was
        built, its records counted, and why one of them is missing, in words
        that name no folder of the edge."""
        if self.predates():
            return {"built": "", "rows": None, "reason": PREDATES}
        copy = self.copy()
        if not copy:
            return {"built": "", "rows": None, "reason": NO_COPY}
        shared = os.path.dirname(copy)

        def words(e):
            return str(e).replace(copy, "the copy").replace(self.folder, "the copy").replace(shared, "the copy")

        try:
            out, _ = tools.run([self.grype, "db", "status", "-o", "json"], STATUS_TIMEOUT, cancel,
                               env=env(copy), what="grype db status")
            d = json.loads(out)
            when = str(d.get("built") or "") if d.get("valid") else ""
            why = "" if when else "Grype does not accept this copy%s" % (
                ": " + words(d["error"]) if d.get("error") else "")
        except tools.ToolFailed as e:
            when, why = "", words(e)
        except (ValueError, AttributeError):
            when, why = "", "grype db status gave an answer that is not JSON"
        if not when:
            return {"built": "", "rows": None, "reason": why}
        try:
            return {"built": when, "rows": count(copy), "reason": ""}
        except (OSError,) + DB_ERRORS as e:
            return {"built": when, "rows": None, "reason": "its records could not be counted: " + words(e)}

    def published(self, ids):
        """(published_dates of ids from this copy, "" or why there are
        none): a copy that cannot be read costs the dates, never the scan."""
        if not ids or not self.folder:
            return {}, ""
        try:
            return published_dates(self.folder, ids), ""
        except OSError as e:
            return {}, str(e)
        except DB_ERRORS as e:
            return {}, "%s: %s" % (DB_FILE, e)

    def match(self, sbom_path, out, timeout, cancel):
        tools.run([self.grype, "sbom:" + sbom_path, "-q", "-o", "json=" + out], timeout, cancel,
                  cwd=os.path.dirname(out), env=env(self.folder), what="Grype")
        with open(out) as fh:
            return json.load(fh)
