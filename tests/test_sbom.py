"""The sbom kind (1.2.0; vuln_status and the late copy 1.2.2, the SPDX root left out 1.2.3, contract 2, CUSTOM-21): an uploaded CycloneDX or
SPDX document, given by the edge as a read-only path, converted by Syft and
published on the repository scan's outputs as sbom:<target id>/<file name>."""

import glob
import gzip
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from sbom import policy, scan, tools, vulndb  # noqa: E402

import test_contract  # noqa: E402  (a module: its own cases are not run twice)

ROOT = test_contract.ROOT

HERE = os.path.join(ROOT, "tests", "sbom")
BUILT = os.path.exists(os.path.join(ROOT, "tools", "syft"))


def doc(path, name=None):
    return {"path": path, "name": name or os.path.basename(path), "size": os.path.getsize(path), "sha256": "x"}


class Policy(unittest.TestCase):
    def test_sbom_kind_takes_its_file_and_nothing_else(self):
        p = os.path.join(HERE, "cyclonedx.json")
        self.assertEqual(policy.check({"url_type": "sbom", "document": doc(p)}), ("sbom", p))
        self.assertEqual(policy.check({"url_type": "sbom", "document": doc(p), "url": "psf/requests"}),
                         ("sbom", p))  # unused on Kind sbom
        for bad, words in (({"url_type": "sbom"}, policy.W_NO_DOCUMENT),
                           ({"url_type": "sbom", "document": {"name": "a.json"}}, policy.W_NO_DOCUMENT),
                           ({"url_type": "repository", "url": "psf/requests", "document": doc(p)},
                            policy.W_DOCUMENT_NOT_HERE),
                           ({"url_type": "image", "url": "alpine:3.20", "document": doc(p)},
                            policy.W_DOCUMENT_NOT_HERE),
                           ({"url_type": "repository"}, "no address")):
            with self.assertRaises(policy.BadTarget, msg=bad) as e:
                policy.check(bad)
            self.assertIn(words, str(e.exception))


class SpdxRoot(unittest.TestCase):
    """The element an SPDX document DESCRIBES is its subject, not a package
    (T1930): spdx_root names it as Syft does, drop_root takes it out."""

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="sbom-root-")

    def tearDown(self):
        shutil.rmtree(self.work)

    def root(self, text):
        p = os.path.join(self.work, "d")
        with open(p, "w") as fh:
            fh.write(text)
        return scan.spdx_root(p)

    def test_the_apps_export_describes_its_repository(self):
        self.assertEqual(scan.spdx_root(os.path.join(HERE, "exported.spdx.json")), "Root")

    def test_each_way_of_saying_it(self):
        j = '{"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", %s}'
        self.assertEqual(self.root(j % '"documentDescribes": ["SPDXRef-App"]'), "App")
        self.assertEqual(self.root(j % '"relationships": [{"spdxElementId": "SPDXRef-App", '
                                       '"relationshipType": "DESCRIBED_BY", "relatedSpdxElement": "SPDXRef-DOCUMENT"}]'),
                         "App")
        tv = "SPDXVersion: SPDX-2.3\nSPDXID: SPDXRef-DOCUMENT\n%s\n"
        self.assertEqual(self.root(tv % "Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-fw"), "fw")
        self.assertEqual(self.root(tv % "Relationship: SPDXRef-fw DESCRIBED_BY SPDXRef-DOCUMENT"), "fw")
        # A tag-value document's own id is its first SPDXID line, as JSON's is its SPDXID.
        own = "SPDXVersion: SPDX-2.3\nSPDXID: SPDXRef-Doc\nRelationship: SPDXRef-Doc DESCRIBES SPDXRef-fw\n"
        self.assertEqual(self.root(own), "fw")

    def test_no_single_subject_drops_nothing(self):
        self.assertEqual(scan.spdx_root(os.path.join(HERE, "firmware.spdx")), "")  # describes nothing
        self.assertEqual(scan.spdx_root(os.path.join(HERE, "cyclonedx.json")), "")
        self.assertEqual(self.root('{"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", '
                                   '"documentDescribes": ["SPDXRef-a", "SPDXRef-b"]}'), "")
        self.assertEqual(self.root("not a document"), "")
        self.assertEqual(scan.spdx_root(os.path.join(self.work, "gone")), "")

    def test_a_versioned_root_is_a_package(self):
        # CC-122 option B: only a described element without a version is the document's subject.
        j = ('{"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "documentDescribes": ["SPDXRef-lib"], '
             '"packages": [{"SPDXID": "SPDXRef-lib", "name": "log4j-core"%s}]}')
        self.assertEqual(self.root(j % ', "versionInfo": "2.14.1"'), "")
        self.assertEqual(self.root(j % ', "versionInfo": "NOASSERTION"'), "lib")
        self.assertEqual(self.root(j % ''), "lib")
        self.assertEqual(self.root(j % ', "versionInfo": ""'), "lib")
        tv = ("SPDXVersion: SPDX-2.3\nSPDXID: SPDXRef-DOCUMENT\n\nPackageName: log4j-core\nSPDXID: SPDXRef-lib\n"
              "%s\nPackageName: other\nSPDXID: SPDXRef-other\nPackageVersion: 9\n\n"
              "Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-lib\n")
        self.assertEqual(self.root(tv % "PackageVersion: 2.14.1\n"), "")
        self.assertEqual(self.root(tv % "PackageVersion: NOASSERTION\n"), "lib")
        self.assertEqual(self.root(tv % ""), "lib")
        self.assertEqual(self.root(tv % "PackageVersion: \n"), "lib")

    def test_a_too_deeply_nested_document_is_refused_in_words(self):
        # json.loads raises RecursionError, not ValueError: the scan fails with words, never a crash (T1984).
        with self.assertRaises(tools.ToolFailed) as e:
            self.root('{"spdxVersion": "SPDX-2.3", "x": ' + "[" * 100000 + "]" * 100000 + "}")
        self.assertEqual(str(e.exception), "the document nests too deeply to read")

    def test_drop_root(self):
        # drop_root takes out the id spdx_root named, whatever that package holds.
        d = {"artifacts": [{"id": "Root", "name": "lib", "version": "1.0", "purl": "pkg:npm/lib@1.0"},
                           {"id": "Package-0"}, {"id": "Package-1"}],
             "artifactRelationships": [{"parent": "Root", "child": "Package-0", "type": "contains"},
                                       {"parent": "Package-1", "child": "Package-0", "type": "dependency-of"}]}
        self.assertEqual(scan.drop_root(d, "Root")["artifacts"], [{"id": "Package-0"}, {"id": "Package-1"}])
        self.assertEqual(scan.drop_root(d, "")["artifacts"], [{"id": "Package-0"}, {"id": "Package-1"}])
        pk = scan.package_rows(d, [])
        self.assertEqual(scan.relationship_rows(d, {p["pkg_id"] for p in pk}),
                         [{"from_pkg_id": "Package-1", "to_pkg_id": "Package-0", "rel_type": "dependency-of"}])


@unittest.skipUnless(BUILT, "tools/ is not built")
class Convert(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="sbom-convert-")

    def tearDown(self):
        shutil.rmtree(self.work)

    def rows(self, name):
        d = scan.syft_convert(os.path.join(HERE, name), os.path.join(self.work, "out.json"), 60, tools.Cancel())
        pk = scan.package_rows(d, [])
        return pk, scan.relationship_rows(d, {p["pkg_id"] for p in pk})

    def test_cyclonedx(self):
        pk, rels = self.rows("cyclonedx.json")
        self.assertTrue({("requests", "2.19.0"), ("urllib3", "1.23")} <= {(p["name"], p["version"]) for p in pk})
        self.assertEqual([(r["from_pkg_id"], r["to_pkg_id"], r["rel_type"]) for r in rels],
                         [("pkg:pypi/urllib3@1.23", "pkg:pypi/requests@2.19.0", "dependency-of")])

    def test_spdx_exported_by_the_app_without_its_root(self):
        d = scan.syft_convert(os.path.join(HERE, "exported.spdx.json"), os.path.join(self.work, "out.json"), 60,
                              tools.Cancel())
        self.assertIn("Root", {a["id"] for a in d["artifacts"]})  # what Syft does, and why the drop exists
        d = scan.drop_root(d, scan.spdx_root(os.path.join(HERE, "exported.spdx.json")))
        self.assertEqual(sorted((p["name"], p["version"]) for p in scan.package_rows(d, [])),
                         [("checkout", "v4"), ("urllib3", "1.23")])

    def test_spdx_tag_value(self):
        pk, rels = self.rows("firmware.spdx")
        self.assertEqual({(p["name"], p["version"], p["type"]) for p in pk},
                         {("lodash", "4.17.15", "npm"), ("minimist", "1.2.0", "npm")})
        self.assertEqual(len(rels), 1)


@unittest.skipUnless(BUILT, "tools/ is not built")
class SbomTargetOverTheContract(test_contract.Contract):
    """An sbom target over the contract, vulnerabilities off: its rows come
    named after the file, never its path, and a target without its file is
    refused in words."""

    def test_test_op(self):
        pass

    def test_lifecycle(self):
        given = os.path.join(self.state, "given")  # the edge's read-only file, elsewhere
        os.makedirs(given)
        path = os.path.join(given, "document")
        shutil.copy(os.path.join(HERE, "cyclonedx.json"), path)
        self.init()
        r = self.call("start", {"subscriptions": [
            {"target": "s1", "kind": "stream", "secrets": {},
             "address": {"url_type": "sbom", "poll_interval_sec": 0, "document": doc(path, "app.cdx.json")}},
            {"target": "s2", "kind": "stream", "secrets": {}, "address": {"url_type": "sbom"}}]})
        self.assertTrue(r["ok"], r)
        r = self.call("action", {"name": "run_scan", "args": {}, "target": "s2"})
        self.assertFalse(r["ok"])
        self.assertIn(policy.W_NO_DOCUMENT, r["error"])
        deadline = time.time() + 60
        while time.time() < deadline and not any(e["event"] == "rows" and e["output"] == "metadata"
                                                 for e in self.events):
            self.sock.settimeout(max(1, deadline - time.time()))
            self.call("health", {})
            time.sleep(0.5)
        rows = {e["output"]: e["rows"] for e in self.events if e["event"] == "rows" and e["target"] == "s1"}
        self.assertEqual(rows["metadata"][0]["url_type"], "sbom", self.events)
        self.assertEqual(rows["metadata"][0]["total_packages"], 3)
        self.assertNotIn("vulnerabilities", rows)  # off in init
        for out in ("packages", "relationships", "metadata"):
            self.assertEqual({r["source_url"] for r in rows[out]}, {"sbom:s1/app.cdx.json"}, out)
        # s2 is refused: only its scan row, failed with the refusal's words (T1906).
        s2 = [(e["output"], r["analyser"], r["status"], policy.W_NO_DOCUMENT in r["words"])
              for e in self.events if e["event"] == "rows" and e["target"] == "s2" for r in e["rows"]]
        self.assertEqual(s2, [("analysers", "scan", "failed", True)])
        # Run scan is the re-match: the stored package list, no conversion and,
        # vulnerabilities off, no Grype; the same rows again.
        first = sorted((r["pkg_id"], r["name"], r["version"]) for r in rows["packages"])
        del self.events[:]
        r = self.call("action", {"name": "run_scan", "args": {}, "target": "s1"})
        self.assertTrue(r["ok"], r)
        deadline = time.time() + 60
        while time.time() < deadline and not any(e["event"] == "rows" and e["output"] == "metadata"
                                                 for e in self.events):
            self.sock.settimeout(max(1, deadline - time.time()))
            self.call("health", {})
            time.sleep(0.5)
        rows = {e["output"]: e["rows"] for e in self.events if e["event"] == "rows" and e["target"] == "s1"}
        self.assertEqual([(m["scan_type"], m["total_packages"], m.get("total_vulns", "none"), m["vuln_status"])
                          for m in rows["metadata"]],
                         [("rematch", 3, "none", "off")], self.events)
        self.assertNotIn("vulnerabilities", rows)
        self.assertEqual(sorted((r["pkg_id"], r["name"], r["version"]) for r in rows["packages"]), first)
        self.assertEqual({r["source_url"] for r in rows["packages"]}, {"sbom:s1/app.cdx.json"})


    def test_an_exported_spdx_files_root_is_no_package(self):
        path = os.path.join(self.state, "document")
        shutil.copy(os.path.join(HERE, "exported.spdx.json"), path)
        self.init()
        r = self.call("start", {"subscriptions": [
            {"target": "s1", "kind": "stream", "secrets": {},
             "address": {"url_type": "sbom", "poll_interval_sec": 0, "document": doc(path, "requests-spdx.json")}}]})
        self.assertTrue(r["ok"], r)
        deadline = time.time() + 60
        while time.time() < deadline and not any(e["event"] == "rows" and e["output"] == "metadata"
                                                 for e in self.events):
            self.sock.settimeout(max(1, deadline - time.time()))
            self.call("health", {})
            time.sleep(0.5)
        rows = {e["output"]: e["rows"] for e in self.events if e["event"] == "rows" and e["target"] == "s1"}
        self.assertEqual(rows["metadata"][0]["total_packages"], 2, self.events)
        self.assertEqual(sorted((p["name"], p["version"]) for p in rows["packages"]),
                         [("checkout", "v4"), ("urllib3", "1.23")])
        # A list stored before 1.2.3 still holds the root: its re-match (Run scan) drops it (T1984).
        [kept] = glob.glob(os.path.join(self.state, "**", "sboms", "*.json.gz"), recursive=True)
        with gzip.open(kept, "rb") as fh:
            d = json.loads(fh.read())
        d["syft"]["artifacts"].append({"id": "Root", "name": "psf/requests", "version": "", "type": ""})
        with gzip.open(kept, "wb") as fh:
            fh.write(json.dumps(d).encode())
        del self.events[:]
        r = self.call("action", {"name": "run_scan", "args": {}, "target": "s1"})
        self.assertTrue(r["ok"], r)
        deadline = time.time() + 60
        while time.time() < deadline and not any(e["event"] == "rows" and e["output"] == "metadata"
                                                 for e in self.events):
            self.sock.settimeout(max(1, deadline - time.time()))
            self.call("health", {})
            time.sleep(0.5)
        rows = {e["output"]: e["rows"] for e in self.events if e["event"] == "rows" and e["target"] == "s1"}
        self.assertEqual([(m["scan_type"], m["total_packages"]) for m in rows["metadata"]], [("rematch", 2)],
                         self.events)
        self.assertEqual(sorted(p["name"] for p in rows["packages"]), ["checkout", "urllib3"])


@unittest.skipUnless(BUILT and os.environ.get("SBOM_REAL_GRYPE") == "1",
                     "downloads Grype's database (about a minute): SBOM_REAL_GRYPE=1 tests/run, after build.sh")
class SbomTargetWithVulnerabilities(test_contract.Contract):
    """Vulnerabilities on, the real Grype database: an sbom target's first scan
    is full and its Grype rows are named after the file; its Run scan is the
    re-match (packages and relationships from the stored package list, no
    conversion; Grype reads the uploaded document again), with the same rows.
    For CycloneDX and SPDX alike, every Grype row's pkg_id is a Packages row's
    pkg_id: Grype and Syft decode the document the same way."""

    @classmethod
    def setUpClass(cls):
        cls.shared = tempfile.mkdtemp(prefix="sbom-grype-")
        gen = os.path.join(cls.shared, "gen-1")
        os.makedirs(gen)
        vulndb.update(gen)
        os.symlink("gen-1", os.path.join(cls.shared, "current"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.shared, ignore_errors=True)

    def extra_env(self):
        return {"OTCONN_SHARED_DIR": os.path.join(self.shared, "current")}

    def test_test_op(self):
        pass

    def scans(self, n):
        """The first n Metadata rows of s1, waiting for them."""
        deadline = time.time() + 300
        while True:
            meta = [r for e in self.events if e["event"] == "rows" and e["target"] == "s1"
                    and e["output"] == "metadata" for r in e["rows"]]
            if len(meta) >= n or time.time() > deadline:
                return meta
            self.sock.settimeout(max(1, deadline - time.time()))
            self.call("health", {})
            time.sleep(0.5)

    def vulns(self):
        return sorted((r["package_name"], r["vulnerability_id"], r["source_url"], r["pkg_id"]) for e in self.events
                      if e["event"] == "rows" and e["output"] == "vulnerabilities" for r in e["rows"])

    def test_lifecycle(self):
        self.lifecycle("cyclonedx.json", "app.cdx.json", {"requests", "urllib3"}, 3)

    def lifecycle(self, sample, name, vulnerable, packages_n):
        path = os.path.join(self.state, "document")
        shutil.copy(os.path.join(HERE, sample), path)
        r = self.call("init", {"settings": {"timeout_sec": 600, "vulnerabilities": True}, "secrets": {},
                               "state_dir": self.state, "connection": {"name": "t", "xuid": "x"}})
        self.assertTrue(r["ok"], r)
        r = self.call("start", {"subscriptions": [
            {"target": "s1", "kind": "stream", "secrets": {},
             "address": {"url_type": "sbom", "poll_interval_sec": 0, "document": doc(path, name)}}]})
        self.assertTrue(r["ok"], r)
        meta = self.scans(1)
        self.assertEqual([(m["scan_type"], m["url_type"]) for m in meta], [("full", "sbom")], self.events)
        first = self.vulns()
        self.assertTrue(first, self.events)
        self.assertEqual(meta[0]["total_vulns"], len(first))
        self.assertTrue(vulnerable <= {v[0] for v in first}, first)
        self.assertEqual({v[2] for v in first}, {"sbom:s1/" + name})
        packages = {r["pkg_id"] for e in self.events if e["event"] == "rows" and e["output"] == "packages"
                    for r in e["rows"]}
        self.assertTrue({v[3] for v in first} <= packages, (first, packages))  # Grype's ids are Syft's
        del self.events[:]
        r = self.call("action", {"name": "run_scan", "args": {}, "target": "s1"})
        self.assertTrue(r["ok"], r)
        meta = self.scans(1)
        self.assertEqual([(m["scan_type"], m["total_packages"]) for m in meta], [("rematch", packages_n)],
                         self.events)
        self.assertEqual(self.vulns(), first)


    def root_scan(self, version):
        """The app's export, its root given a purl Grype matches and version:
        the scan's metadata and Vulnerabilities rows."""
        with open(os.path.join(HERE, "exported.spdx.json")) as f:
            d = json.load(f)
        root = next(p for p in d["packages"] if p["SPDXID"] == "SPDXRef-Root")
        root.update(name="requests", versionInfo=version, externalRefs=[
            {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
             "referenceLocator": "pkg:pypi/requests@2.19.0"}])
        path = os.path.join(self.state, "document")
        with open(path, "w") as f:
            json.dump(d, f)
        r = self.call("init", {"settings": {"timeout_sec": 600, "vulnerabilities": True}, "secrets": {},
                               "state_dir": self.state, "connection": {"name": "t", "xuid": "x"}})
        self.assertTrue(r["ok"], r)
        r = self.call("start", {"subscriptions": [
            {"target": "s1", "kind": "stream", "secrets": {},
             "address": {"url_type": "sbom", "poll_interval_sec": 0, "document": doc(path, "requests-spdx.json")}}]})
        self.assertTrue(r["ok"], r)
        meta = self.scans(1)
        found = self.vulns()
        self.assertIn("urllib3", {v[0] for v in found}, found)  # Grype ran and matched
        self.assertEqual(meta[0]["total_vulns"], len(found))
        return meta, found

    def test_an_spdx_roots_vulnerabilities_go_with_it(self):
        """T1930: a versionless root (NOASSERTION, as the app writes it) with a
        purl Grype matches leaves no Vulnerabilities row: Grype's id for it is
        the one dropped from the packages."""
        meta, found = self.root_scan("NOASSERTION")
        self.assertEqual([(m["scan_type"], m["total_packages"]) for m in meta], [("full", 2)], self.events)
        self.assertNotIn("Root", {v[3] for v in found}, found)

    def test_a_versioned_root_keeps_its_vulnerabilities(self):
        """CC-122 option B: a described element with a version is a real
        package, counted and matched (log4j-core 2.14.1 keeps Log4Shell)."""
        meta, found = self.root_scan("2.19.0")
        self.assertEqual([(m["scan_type"], m["total_packages"]) for m in meta], [("full", 3)], self.events)
        self.assertIn("Root", {v[3] for v in found}, found)


class SpdxTargetWithVulnerabilities(SbomTargetWithVulnerabilities):
    """The same over the SPDX sample: Grype's ids for an SPDX document's
    packages are the ids Syft's conversion gave them (the Packages join)."""

    def test_lifecycle(self):
        self.lifecycle("firmware.spdx", "firmware.spdx", {"lodash", "minimist"}, 2)

class CopyArrivesAfterTheFirstScan(SbomTargetWithVulnerabilities):
    """T1921, the empty edge: the first scan runs before the edge has its first
    copy, so it matches nothing and says so (vuln_status waiting, never a bare
    0); once the edge swaps the copy in, the connector matches the same
    known-vulnerable document again at once, not at its next poll a day away,
    and its Grype rows come."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        os.remove(os.path.join(cls.shared, "current"))  # the download has not ended yet

    # The SPDX root cases need the copy from the first scan: the classes above run them.
    test_an_spdx_roots_vulnerabilities_go_with_it = None
    test_a_versioned_root_keeps_its_vulnerabilities = None

    def test_lifecycle(self):
        path = os.path.join(self.state, "document")
        shutil.copy(os.path.join(HERE, "cyclonedx.json"), path)
        r = self.call("init", {"settings": {"timeout_sec": 600, "vulnerabilities": True}, "secrets": {},
                               "state_dir": self.state, "connection": {"name": "t", "xuid": "x"}})
        self.assertTrue(r["ok"], r)
        r = self.call("start", {"subscriptions": [
            {"target": "s1", "kind": "stream", "secrets": {},
             "address": {"url_type": "sbom", "poll_interval_sec": 86400, "document": doc(path, "app.cdx.json")}}]})
        self.assertTrue(r["ok"], r)
        meta = self.scans(1)
        self.assertEqual([(m["vuln_status"], "total_vulns" in m) for m in meta], [("waiting", False)], self.events)
        self.assertEqual(self.vulns(), [])
        os.symlink("gen-1", os.path.join(self.shared, "current"))  # the edge's swap
        meta = self.scans(2)
        self.assertEqual([(m["scan_type"], m["vuln_status"]) for m in meta[1:]], [("rematch", "matched")],
                         self.events)
        found = self.vulns()
        self.assertTrue({"requests", "urllib3"} <= {v[0] for v in found}, found)
        self.assertEqual(meta[1]["total_vulns"], len(found))


if __name__ == "__main__":
    unittest.main()
