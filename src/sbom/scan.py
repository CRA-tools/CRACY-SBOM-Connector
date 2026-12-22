"""One scan of one target with the bundled programs: otdots-fetch (git),
Syft (packages, or an uploaded document converted) and Grype
(vulnerabilities), and the rows they give."""

import json
import os

from . import repo, tools

SYFT_ENV = {"SYFT_CHECK_FOR_APP_UPDATE": "false"}
HEAD_TIMEOUT = 60
TAG_TIMEOUT = 30
REL_TYPES = {"dependency-of", "contains", "ownership-by-file-overlap"}


def _fetch_env(token):
    return {"OTDOTS_FETCH_TOKEN": token} if token else {}


def head(url, token, cancel):
    out, _ = tools.run([tools.FETCH, "head", url], HEAD_TIMEOUT, cancel, env=_fetch_env(token),
                       what="reading the repository's head")
    c = out.decode().strip()
    if len(c) < 40:
        raise tools.ToolFailed("the repository answered no head commit")
    return c


def clone(url, token, tree, commit, timeout, cancel):
    out, _ = tools.run([tools.FETCH, "clone", url, tree, commit], timeout, cancel, env=_fetch_env(token),
                       what="fetching the repository")
    return json.loads(out)


def add_tags(subs, cancel):
    """Each submodule's release tag at its commit, asked of its own
    repository without a token (so only a public one answers)."""
    by_url = {}
    for s in subs:
        if s.get("url") and s.get("commit"):
            by_url.setdefault(s["url"], [])
    for url in list(by_url)[:repo.MAX_TAG_LOOKUPS]:
        cancel.check()
        try:
            out, _ = tools.run([tools.FETCH, "tags", url], TAG_TIMEOUT, cancel, what="listing tags")
            by_url[url] = json.loads(out) or {}
        except (tools.ToolFailed, ValueError):
            by_url[url] = {}
    for s in subs:
        listing = by_url.get(s.get("url")) or {}
        s["tag"] = repo.pick_tag(listing.get(s.get("commit", "").lower()) or [])


def syft_repository(tree, out, timeout, cancel):
    tools.run([tools.SYFT, "scan", "dir:" + tree, "-q", "-o", "syft-json=" + out] + repo.SYFT_ARGS,
              timeout, cancel, cwd=os.path.dirname(out), env=SYFT_ENV, what="Syft")
    with open(out) as fh:
        return json.load(fh)


def registry_authority(ref):
    first = ref.split("/")[0]
    if "/" in ref and ("." in first or ":" in first or first == "localhost"):
        return first
    return "index.docker.io"


def syft_image(ref, username, password, out, timeout, cancel):
    env = dict(SYFT_ENV)
    if username:
        env.update({"SYFT_REGISTRY_AUTH_AUTHORITY": registry_authority(ref),
                    "SYFT_REGISTRY_AUTH_USERNAME": username,
                    "SYFT_REGISTRY_AUTH_PASSWORD": password or ""})
    tools.run([tools.SYFT, "scan", "registry:" + ref, "-q", "-o", "syft-json=" + out], timeout, cancel,
              cwd=os.path.dirname(out), env=env, what="Syft")
    with open(out) as fh:
        return json.load(fh)


def syft_convert(path, out, timeout, cancel):
    """An uploaded CycloneDX or SPDX document in Syft's own form: its
    packages and relationships, read where the edge keeps it (read-only)."""
    tools.run([tools.SYFT, "convert", path, "-q", "-o", "syft-json=" + out], timeout, cancel,
              cwd=os.path.dirname(out), env=SYFT_ENV, what="Syft")
    with open(out) as fh:
        return json.load(fh)


def spdx_root(path):
    """The id Syft gives the element an SPDX document (JSON or tag-value)
    DESCRIBES, the thing it is about, when that element has no version
    (versionInfo absent, empty or NOASSERTION, as the SBOM app's export
    writes it): "" for a document that describes none or several, whose
    described element has a version (a real package, kept: CC-122 option B),
    or that is not SPDX. Syft lists that element as one more package (a
    CycloneDX metadata.component becomes the source instead). A JSON
    document nested too deeply to read is refused in words (ToolFailed)."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return ""
    described, versions = set(), {}
    try:
        d = json.loads(text)
    except ValueError:
        d = None
    except RecursionError:  # nested past Python's limit: no SBOM is (CC-122, OtDots T1984)
        raise tools.ToolFailed("the document nests too deeply to read")
    if isinstance(d, dict):
        if "spdxVersion" not in d:
            return ""
        me = d.get("SPDXID") or "SPDXRef-DOCUMENT"
        described.update(x for x in d.get("documentDescribes") or [] if isinstance(x, str))
        for p in d.get("packages") or []:
            if isinstance(p, dict) and isinstance(p.get("SPDXID"), str):
                versions[p["SPDXID"]] = p.get("versionInfo")
        for r in d.get("relationships") or []:
            if not isinstance(r, dict):
                continue
            a, t, b = r.get("spdxElementId"), r.get("relationshipType"), r.get("relatedSpdxElement")
            if a == me and t == "DESCRIBES":
                described.add(b)
            elif b == me and t == "DESCRIBED_BY":
                described.add(a)
    elif d is None and "SPDXVersion:" in text:
        me = None  # the document's own id: its first SPDXID line, before any package
        pkg = None  # the package a PackageVersion line belongs to: the SPDXID after its PackageName
        for line in text.splitlines():
            f = line.split()
            if me is None and len(f) == 2 and f[0] == "SPDXID:":
                me = f[1]
            elif f[:1] == ["PackageName:"]:
                pkg = ""
            elif pkg == "" and len(f) == 2 and f[0] == "SPDXID:":
                pkg = f[1]
                versions[pkg] = None
            elif pkg and f[:1] == ["PackageVersion:"]:
                versions[pkg] = line.split(":", 1)[1].strip()
            elif len(f) == 4 and f[0] == "Relationship:":
                if f[1] == (me or "SPDXRef-DOCUMENT") and f[2] == "DESCRIBES":
                    described.add(f[3])
                elif f[3] == (me or "SPDXRef-DOCUMENT") and f[2] == "DESCRIBED_BY":
                    described.add(f[1])
    described.discard(None)
    if len(described) != 1:
        return ""
    root = described.pop()
    if (versions.get(root) or "NOASSERTION") != "NOASSERTION":
        return ""  # a described element with a version is a real package (option B)
    return root[len("SPDXRef-"):] if isinstance(root, str) and root.startswith("SPDXRef-") else ""


def drop_root(doc, root):
    """doc (Syft's form) without the package root names, if any."""
    if root:
        doc["artifacts"] = [a for a in doc.get("artifacts") or [] if a.get("id") != root]
    return doc


# --- rows -------------------------------------------------------------------

def package_rows(doc, extras):
    rows = []
    for a in (doc.get("artifacts") or []) + list(extras):
        lic = []
        for l in a.get("licenses") or []:
            v = (l.get("spdxExpression") or l.get("value")) if isinstance(l, dict) else l
            if v:
                lic.append(v)
        locs = a.get("locations") or []
        rows.append({"pkg_id": a.get("id", ""), "name": a.get("name", ""), "version": a.get("version", ""),
                     "type": a.get("type", ""), "language": a.get("language", ""),
                     "licenses": json.dumps(lic), "location": locs[0].get("path", "") if locs else ""})
    rows.sort(key=lambda r: (r["name"], r["version"], r["type"], r["pkg_id"]))
    return rows


def relationship_rows(doc, ids):
    seen, rows = set(), []
    for r in doc.get("artifactRelationships") or []:
        t, f, c = r.get("type"), r.get("parent"), r.get("child")
        if t not in REL_TYPES or f not in ids or c not in ids:
            continue
        k = (f, c, t)
        if k in seen:
            continue
        seen.add(k)
        rows.append({"from_pkg_id": f, "to_pkg_id": c, "rel_type": t})
    return rows


def resolve_id(v, related):
    vid = v.get("id", "")
    if vid.startswith("CVE-"):
        return vid
    for r in related or []:
        if str(r.get("id", "")).startswith("CVE-"):
            return r["id"]
    return vid


def vulnerability_ids(grype_doc):
    """Every id a match is known by (Grype's own and the CVE it resolves
    to): the ids whose publication day vulnerability_rows looks up."""
    ids = set()
    for m in grype_doc.get("matches") or []:
        v = m.get("vulnerability") or {}
        ids.add(v.get("id", ""))
        ids.add(resolve_id(v, m.get("relatedVulnerabilities")))
    ids.discard("")
    return ids


def vulnerability_rows(grype_doc, published=None):
    """One row per package and vulnerability. published maps an id in
    capitals to its publication day (vulndb.published_dates); the row's own
    id (CVE first) wins over the id Grype matched, and "" means unknown."""
    published = published or {}
    seen, rows = set(), []
    for m in grype_doc.get("matches") or []:
        v, art = m.get("vulnerability") or {}, m.get("artifact") or {}
        pkg = art.get("id", "")
        vid = resolve_id(v, m.get("relatedVulnerabilities"))
        if (pkg, vid) in seen:
            continue
        seen.add((pkg, vid))
        score = 0.0
        for c in v.get("cvss") or []:
            score = max(score, float((c.get("metrics") or {}).get("baseScore") or 0))
        fixes = (v.get("fix") or {}).get("versions") or []
        rows.append({"pkg_id": pkg, "vulnerability_id": vid, "severity": str(v.get("severity", "")).lower(),
                     "score": score, "fixed_version": fixes[0] if fixes else "",
                     "description": v.get("description", ""), "cve_urls": json.dumps(v.get("urls") or []),
                     "package_name": art.get("name", ""), "package_version": art.get("version", ""),
                     "package_type": art.get("type", ""),
                     "published_date": published.get(vid.upper()) or published.get(
                         str(v.get("id", "")).upper()) or ""})
    return rows
