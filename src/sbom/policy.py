"""What a target may be (the built-in Syft connection's rules, kept): a
repository is an https git address without a user name or password in it; an
image is a registry reference, pulled from the registry only (never a local
Docker, Podman or containerd daemon); an SBOM is the uploaded document the
edge gives as a read-only path (contract 2); its url and token go unused.
The edge already refuses a document on another kind and an sbom target
without one (x-file's `when`); the checks here are the connector's own. Loopback, link-local, cloud-metadata and
other reserved addresses are refused here when written as an address. A private
network address (RFC 1918, unique-local) or an internal name is left to the
edge's egress guard, which decides for every name at connect time: it refuses
them, except, on the single edition and for a package signed by one of the
install's own keys, the install's internal git hosts
(OTDOTS_SCAN_INTERNAL_GIT_HOSTS)."""

import ipaddress
import re
from urllib.parse import urlsplit

REPOSITORY = "repository"
IMAGE = "image"
SBOM = "sbom"  # an uploaded CycloneDX or SPDX document (contract 2's file field)
DOCUMENT = "document"
W_NO_DOCUMENT = "file needed: upload a CycloneDX or SPDX document"
W_DOCUMENT_NOT_HERE = "a repository or image target takes no document: remove this target and add it again without one"

_OWNER_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_HOSTED = re.compile(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(:[0-9]+)?/[^\s]+$")
# A registry reference: [host[:port]/]path[:tag][@digest].
_IMAGE = re.compile(r"^(?:[A-Za-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9]+(?:[._/-][a-z0-9]+)*"
                    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$")


# Private networks an internal git host may sit on; the guard admits only the
# install's listed ones. Never: the AWS metadata range inside fc00::/7.
_INTERNAL = [ipaddress.ip_network(n) for n in
             ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
_NEVER = [ipaddress.ip_network("fd00:ec2::/32")]


class BadTarget(Exception):
    pass


def _check_host(host):
    if not host:
        raise BadTarget("the address names no host")
    h = host.strip("[]")
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        if h.lower() == "localhost" or h.lower().endswith(".localhost"):
            raise BadTarget("%s is not a public host" % host)
        return
    if ip.is_global and not ip.is_multicast:
        return
    if any(ip in n for n in _INTERNAL) and not any(ip in n for n in _NEVER):
        return  # the egress guard decides (the install's internal git hosts)
    raise BadTarget("%s is not a public address" % host)


def repository_url(url):
    """The https address to fetch for a repository target, or BadTarget."""
    u = (url or "").strip()
    if not u:
        raise BadTarget("the target has no address")
    if _OWNER_REPO.match(u):
        u = "https://github.com/" + u
    elif "://" not in u and _HOSTED.match(u):
        u = "https://" + u
    parts = urlsplit(u)
    if parts.scheme != "https":
        raise BadTarget("only an https repository address is scanned")
    if parts.username or parts.password or "@" in parts.netloc:
        raise BadTarget("put the token in the target's token field, not in the address")
    if parts.query or parts.fragment:
        raise BadTarget("the repository address may not have a query or a fragment")
    _check_host(parts.hostname)
    path = parts.path.rstrip("/")
    if path.count("/") < 1 or path == "":
        raise BadTarget("the repository address names no repository")
    return "https://%s%s" % (parts.netloc.lower(), path)


def image_ref(ref):
    """The registry reference to pull for an image target, or BadTarget."""
    r = (ref or "").strip()
    for prefix in ("registry:", "docker://"):
        if r.startswith(prefix):
            r = r[len(prefix):]
    if "://" in r or not _IMAGE.match(r):
        raise BadTarget("%r is not a registry image reference (such as alpine:3.20 or ghcr.io/owner/image:tag)" % ref)
    first = r.split("/")[0]
    if "/" in r and ("." in first or ":" in first or first == "localhost"):
        _check_host(first.rsplit(":", 1)[0] if not first.startswith("[") else first)
    return r


def check(address):
    """(kind, fetch address) for a stream target's address, or BadTarget."""
    kind = address.get("url_type") or REPOSITORY
    doc = address.get(DOCUMENT)
    if kind == SBOM:
        if not isinstance(doc, dict) or not doc.get("path"):
            raise BadTarget(W_NO_DOCUMENT)
        return kind, doc["path"]
    if doc:
        raise BadTarget(W_DOCUMENT_NOT_HERE)
    if kind == REPOSITORY:
        return kind, repository_url(address.get("url"))
    if kind == IMAGE:
        return kind, image_ref(address.get("url"))
    raise BadTarget("unknown kind %r" % kind)
