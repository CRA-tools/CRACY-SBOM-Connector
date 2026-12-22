#!/usr/bin/env python3
"""OtDots adapter for scansible (the `ansible` analyser, REQ-004 SCAN-35..37).

scansible prints its results for a person to read. This script imports it
instead and writes ONE JSON document the edge turns into stream rows:

    {
      "entrypoints":  <playbooks and roles found>,
      "findings":     [ {kind, id, severity, subject, location, title, detail, scanner, link} ],
      "dependencies": [ {module, depends_on, kind, where} ],
      "lookups":      <dependencies looked up for advisories>,
      "failed_lookups": <of those, how many could not be looked up>,
      "errors":       [ "<short words>" ]
    }

`findings` holds both kinds the design names: `iac-weakness` (scansible's
security checks) and `iac-dependency-vuln` (known advisories of a module's
dependencies, from Debian's tracker and packages.ecosyste.ms).

A failed lookup is one that raised: a host down, a rate limit, or a
connection the egress check refused. A name the host does not know (404) is
not a failure; scansible returns no advisories for it.

scansible keeps its JAR, cache and Java heap as constants relative to the
working folder (and a 64 GB heap). The job runs this script in a writable
work folder, and this script sets those constants to the job's values
before anything is scanned.

Usage (the edge's analyser job, `scanjob`):
    otdots_scansible.py --tree DIR --out FILE --home DIR --work DIR \
        --java PATH --java-heap 1200m [--java-opt=OPT ...] \
        [--advisories FILE] [--graph-memory BYTES] [--threads N] \
        [--collections DIR]

In the SBOM connector (otdots/sbom-connector) the Ansible collections are not
in site-packages (23 000 files, over the package's limit): the connector
unpacks them once into its state folder and passes that folder, which holds
`ansible_collections/`, as --collections; it goes on sys.path before scansible
is imported, which is where scansible looks for collections.

A JVM flag starts with "-", so it is passed as `--java-opt=-XX:...` (with "="):
argparse would read a separate "-XX:..." as an option of its own.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

# Severity of each security check, by rule code (design, "Per analyser").
RULE_SEVERITY = {
    "SEC001": "low",
    "SEC002": "high",
    "SEC003": "high",
    "SEC004": "medium",
    "SEC005": "medium",
    "SEC006": "medium",
    "SEC007": "medium",
    "SEC008": "high",
}

# The severities a findings row may carry; anything else is "unknown".
SEVERITIES = {"critical", "high", "medium", "low", "unknown"}

# Words longer than this are cut: the edge bounds every field again.
MAX_TEXT = 4000


def cut(text: str | None) -> str:
    text = (text or "").strip()
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 1] + "…"


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--tree", required=True, type=Path, help="the repository tree (read only)")
    p.add_argument("--out", required=True, type=Path, help="the JSON document to write")
    p.add_argument("--home", required=True, type=Path, help="<analyser home>/scansible")
    p.add_argument("--work", required=True, type=Path, help="a writable folder for scansible's caches")
    p.add_argument("--java", required=True, help="absolute path of the java binary")
    p.add_argument("--java-heap", required=True, help="the -Xmx value, e.g. 1200m")
    p.add_argument("--java-opt", action="append", default=[], help="another JVM flag, as --java-opt=-X… (repeatable)")
    p.add_argument("--advisories", type=Path, help="the edge's shared copy of Debian's advisory file (read only)")
    p.add_argument("--graph-memory", type=int, default=0, help="bytes for scansible's in-memory graph database (the job's memory)")
    p.add_argument("--threads", type=int, default=0, help="the job's CPUs, for the graph database's queries")
    p.add_argument("--collections", type=Path, help="a folder holding ansible_collections/ (the connector unpacks them there)")
    return p.parse_args(argv)


def prepare_work_folder(args: argparse.Namespace) -> None:
    """Move into the work folder before scansible is imported.

    scansible opens `cache/...` relative to the working folder, and two of
    its caches are read when its modules are imported.
    """
    work = args.work.resolve()
    (work / "cache").mkdir(parents=True, exist_ok=True)
    (work / "tmp").mkdir(parents=True, exist_ok=True)
    os.chdir(work)
    tempfile.tempdir = str(work / "tmp")
    # Debian's advisory file is the edge's one shared copy (design "One copy
    # per edge"); scansible would download it when cache/ has none, and the
    # job's egress refuses that host, so each Debian lookup then fails.
    if args.advisories:
        link = work / "cache" / "debian_advisories.json"
        if not link.exists():
            import shutil  # a copy: the connector's sandbox makes no links
            shutil.copyfile(args.advisories.resolve(), link)


def configure_scansible(args: argparse.Namespace) -> None:
    """Point scansible's constants at the job's files and limits."""
    from loguru import logger

    # scansible logs to stdout through loguru; keep only warnings, on stderr.
    logger.remove()
    logger.add(sys.stderr, level="WARNING", format="{level}: {message}")

    from scansible.sca import collection_info, module_scanner

    home = args.home.resolve()
    collection_info.COLLECTION_CONTENT_PATH = home / "cache" / "collection_content.json"
    module_scanner.MODULE_SCA_PATH = home / "DependencyPatternMatcher.jar"
    module_scanner.MODULE_SCA_JAVA_MAX_HEAP_SIZE = args.java_heap

    # module_scanner runs `java -Xmx… -jar …` from PATH. Run the job's own
    # java instead, with the job's JVM flags, and nothing else changed.
    real_run = subprocess.run

    def run_with_job_java(cmd, *a, **kw):  # type: ignore[no-untyped-def]
        if isinstance(cmd, list) and cmd and cmd[0] == "java":
            cmd = [args.java, *args.java_opt, *cmd[1:]]
        return real_run(cmd, *a, **kw)

    module_scanner.subprocess.run = run_with_job_java  # type: ignore[attr-defined]

    # The security checks load each playbook into kuzu, an in-memory graph
    # database. By default kuzu reserves 8 TB of address space and sizes its
    # buffer pool from the host's memory, so under the job's memory limit it
    # cannot start. Give it the job's own budget instead.
    import kuzu

    max_db, pool = graph_limits(args.graph_memory)

    class DatabaseWithinTheJob(kuzu.Database):  # type: ignore[misc]
        def __init__(self, database_path=None, **kw):  # type: ignore[no-untyped-def]
            if max_db:
                kw.setdefault("max_db_size", max_db)
                kw.setdefault("buffer_pool_size", pool)
            if args.threads > 0:
                kw.setdefault("max_num_threads", args.threads)
            super().__init__(database_path, **kw)

    kuzu.Database = DatabaseWithinTheJob  # this process is the job: only scansible uses kuzu here

def graph_limits(memory: int) -> tuple[int, int]:
    """kuzu's address-space reservation and buffer pool for a job's memory.

    The reservation is the largest power of two within 40% of the job's
    memory (kuzu reserves it whole; the JVM is not running at that point),
    and the buffer pool is half of it. 0 keeps kuzu's own defaults.
    """
    if memory <= 0:
        return 0, 0
    budget = memory * 40 // 100
    max_db = 1 << (budget.bit_length() - 1) if budget > 0 else 0
    if max_db < 64 << 20:
        max_db = 64 << 20
    return max_db, max_db // 2


def relative_to_tree(tree: Path, entry_root: Path, path: str) -> str:
    """A finding's file, relative to the repository tree."""
    full = (entry_root / path).resolve()
    try:
        return str(full.relative_to(tree))
    except ValueError:
        return path


def security_findings(tree: Path, errors: list[str]) -> tuple[int, list[dict]]:
    """Run scansible's security checks on every playbook and role."""
    from scansible.checks import run_all_checks
    from scansible.constants import DEFAULT_ROLES_PATH
    from scansible.pdg import build_pdg
    from scansible.utils import ProjectPath
    from scansible.utils.entrypoints import find_entrypoints

    role_search_paths = [tree / "roles", tree] + [Path(p) for p in DEFAULT_ROLES_PATH]
    entrypoints = find_entrypoints(tree)
    rows: list[dict] = []
    seen: set[tuple[str, str, int, str]] = set()

    for entrypoint, project_type in entrypoints:
        name = relative_to_tree(tree, tree, str(entrypoint))
        try:
            ctx = build_pdg(entrypoint, role_search_paths, as_pb=project_type == "playbook")
            results = run_all_checks(ctx, enable_security=True, enable_semantics=False)
        except Exception as exc:  # one unreadable playbook must not lose the others
            # The trace goes to standard error, which the edge keeps in its
            # Debug log only; the result carries the exception's type.
            traceback.print_exc(file=sys.stderr)
            errors.append(f"{name}: could not be checked ({type(exc).__name__})")
            continue
        entry_root = ProjectPath.from_root(entrypoint).root
        for f in results:
            loc = f.location
            if loc.is_synthetic:
                where, line = name, 0
            else:
                where, line = relative_to_tree(tree, entry_root, loc.path), loc.start.line
            # A role reached from two playbooks is reported once.
            key = (f.code, where, line, f.summary)
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "kind": "iac-weakness",
                    "id": f.code,
                    "severity": RULE_SEVERITY.get(f.code, "medium"),
                    "subject": where,
                    "location": f"{where}:{line}" if line > 0 else where,
                    "title": cut(f.summary),
                    "detail": cut(f.explanation),
                    "scanner": "scansible",
                    "link": "",
                }
            )
    return len(entrypoints), rows


def vuln_link(vuln_id: str, dep_type: str) -> str:
    if dep_type == "OS":
        return f"https://security-tracker.debian.org/tracker/{vuln_id}"
    if vuln_id.startswith("GHSA-"):
        return f"https://github.com/advisories/{vuln_id}"
    if vuln_id.startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{vuln_id}"
    return ""


def severity_of(raw: str | None) -> str:
    s = (raw or "").strip().lower()
    if s in ("moderate",):
        return "medium"
    if s in ("unimportant", "negligible"):
        return "low"
    return s if s in SEVERITIES else "unknown"


def dependencies_and_vulns(tree: Path, errors: list[str]) -> tuple[list[dict], list[dict], int, int]:
    """The modules the project uses, what they depend on, and those dependencies' advisories."""
    from scansible.sca import _extract_project_dependencies
    from scansible.sca.vulnerabilities import find_vulnerabilities

    try:
        deps = _extract_project_dependencies(tree)
    except Exception as exc:
        traceback.print_exc(file=sys.stderr)
        errors.append(f"the module dependencies could not be read ({type(exc).__name__})")
        return [], [], 0, 0

    usages = {m.name: list(m.usages) for m in deps.modules}
    dep_rows: list[dict] = []
    unique: set[tuple[str, str]] = set()
    for module, module_deps in sorted(deps.module_dependencies.items()):
        where = sorted({relative_to_tree(tree, tree, u.split(":")[0]) for u in usages.get(module, [])})
        for d in sorted(module_deps, key=lambda d: d.name):
            dep_rows.append(
                {
                    "module": module,
                    "depends_on": d.name,
                    "kind": "python" if d.type == "Python" else "os",
                    "where": where,
                }
            )
            unique.add((d.name, d.type))

    vuln_rows: list[dict] = []
    failed = 0
    for name, dep_type in sorted(unique):
        try:
            vulns = find_vulnerabilities(name, dep_type)
        except Exception as exc:  # a host down, a rate limit (429), the egress check
            failed += 1
            # The same line the Augmentor's patch prints; the edge logs it at Debug.
            print(f"LOOKUP-FAILED {name} ({type(exc).__name__})", file=sys.stderr)
            continue
        for v in vulns:
            vuln_rows.append(
                {
                    "kind": "iac-dependency-vuln",
                    "id": v.id,
                    "severity": severity_of(v.severity),
                    "subject": name,
                    "location": "",
                    "title": cut(v.summary or v.description.split("\n")[0]),
                    "detail": cut(v.description),
                    "scanner": "debian" if dep_type == "OS" else "ecosyste.ms",
                    "link": vuln_link(v.id, dep_type),
                }
            )
    return dep_rows, vuln_rows, len(unique), failed


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    tree = args.tree.resolve()
    out = args.out.resolve()
    if not tree.is_dir():
        print(f"the tree {tree} is not a folder", file=sys.stderr)
        return 2

    if args.collections:
        sys.path.append(str(args.collections.resolve()))
    prepare_work_folder(args)
    configure_scansible(args)

    errors: list[str] = []
    entrypoints, weaknesses = security_findings(tree, errors)
    dep_rows, vuln_rows, lookups, failed = dependencies_and_vulns(tree, errors)

    doc = {
        "entrypoints": entrypoints,
        "findings": weaknesses + vuln_rows,
        "dependencies": dep_rows,
        "lookups": lookups,
        "failed_lookups": failed,
        "errors": errors,
    }
    tmp = out.with_suffix(out.suffix + ".part")
    tmp.write_text(json.dumps(doc))
    tmp.replace(out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
