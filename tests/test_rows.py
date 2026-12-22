import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from sbom import analysers as an  # noqa: E402
from sbom import policy, scan, store  # noqa: E402

SYFT = {
    "artifacts": [
        {"id": "a1", "name": "requests", "version": "2.31.0", "type": "python", "language": "python",
         "licenses": [{"value": "Apache 2.0", "spdxExpression": "Apache-2.0"}],
         "locations": [{"path": "/requirements.txt", "accessPath": "/requirements.txt"}],
         "purl": "pkg:pypi/requests@2.31.0", "foundBy": "python-package-cataloger"},
        {"id": "a2", "name": "urllib3", "version": "2.0.0", "type": "python", "language": "python",
         "licenses": [{"value": "MIT"}], "locations": [], "purl": "pkg:pypi/urllib3@2.0.0"},
    ],
    "artifactRelationships": [
        {"parent": "a2", "child": "a1", "type": "dependency-of"},
        {"parent": "a2", "child": "a1", "type": "dependency-of"},
        {"parent": "a1", "child": "f1", "type": "evident-by"},
        {"parent": "a2", "child": "a1", "type": "described-by"},
    ],
    "files": [{"id": "f1"}],
    "source": {"type": "directory"},
}

GRYPE = {"matches": [
    {"vulnerability": {"id": "GHSA-x", "severity": "High", "description": "d", "urls": ["u"],
                       "cvss": [{"metrics": {"baseScore": 7.5}}, {"metrics": {"baseScore": 8.1}}],
                       "fix": {"versions": ["2.0.7"]}},
     "relatedVulnerabilities": [{"id": "CVE-2023-1"}],
     "artifact": {"id": "a2", "name": "urllib3", "version": "2.0.0", "type": "python"}},
    {"vulnerability": {"id": "CVE-2023-1", "severity": "High"},
     "artifact": {"id": "a2", "name": "urllib3", "version": "2.0.0", "type": "python"}},
]}


class Rows(unittest.TestCase):
    def test_packages(self):
        rows = scan.package_rows(SYFT, [])
        self.assertEqual([r["name"] for r in rows], ["requests", "urllib3"])
        self.assertEqual(rows[0]["licenses"], '["Apache-2.0"]')
        self.assertEqual(rows[0]["location"], "/requirements.txt")
        self.assertEqual(rows[1]["location"], "")

    def test_relationships_kept_types_both_ends_once(self):
        rows = scan.relationship_rows(SYFT, {"a1", "a2"})
        self.assertEqual(rows, [{"from_pkg_id": "a2", "to_pkg_id": "a1", "rel_type": "dependency-of"}])

    def test_vulnerabilities_cve_first_deduplicated(self):
        rows = scan.vulnerability_rows(GRYPE)
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual((r["vulnerability_id"], r["severity"], r["score"], r["fixed_version"]),
                         ("CVE-2023-1", "high", 8.1, "2.0.7"))
        self.assertEqual(r["published_date"], "")
        self.assertEqual(scan.vulnerability_rows(GRYPE, {"GHSA-X": "2023-05-01"})[0]["published_date"],
                         "2023-05-01")
        self.assertEqual(scan.vulnerability_rows(GRYPE, {"GHSA-X": "2023-05-01", "CVE-2023-1": "2023-04-30"})[0][
            "published_date"], "2023-04-30")

    def test_minimise_drops_files_and_dangling(self):
        m = store.minimise(SYFT)
        self.assertNotIn("files", m)
        self.assertTrue(all(r["child"] != "f1" for r in m["artifactRelationships"]))


class Targets(unittest.TestCase):
    def test_repository(self):
        self.assertEqual(policy.check({"url": "psf/requests", "url_type": "repository"}),
                         ("repository", "https://github.com/psf/requests"))
        for bad in ("http://github.com/a/b", "https://u:p@github.com/a/b", "https://127.0.0.1/a/b",
                    "https://169.254.169.254/a", "https://[fd00:ec2::254]/a/b", "https://100.64.0.1/a/b",
                    "https://localhost/a/b", "https://github.com/a/b?x=1"):
            with self.assertRaises(policy.BadTarget, msg=bad):
                policy.check({"url": bad, "url_type": "repository"})
        # A private address or an internal name is the egress guard's to decide
        # (the install's internal git hosts, single edition).
        for ok in ("https://10.0.0.5/team/repo", "https://[fd12::5]/team/repo",
                   "https://git.corp.internal/team/repo"):
            self.assertEqual(policy.check({"url": ok, "url_type": "repository"})[1], ok)

    def test_image(self):
        self.assertEqual(policy.check({"url": "alpine:3.20", "url_type": "image"})[1], "alpine:3.20")
        for bad in ("localhost:5000/x", "docker-archive:/x.tar", "Alpine"):
            with self.assertRaises(policy.BadTarget, msg=bad):
                policy.check({"url": bad, "url_type": "image"})


class Analysers(unittest.TestCase):
    def test_plan(self):
        st = {"outcome": an.COMPLETE, "commit": "c", "at": 0}
        self.assertEqual(an.plan(None, "c", False, False), "run")
        self.assertEqual(an.plan(st, "c", True, True), "run")
        self.assertEqual(an.plan(st, "d", False, True), "run")
        self.assertEqual(an.plan(st, "c", False, False), "replay")
        self.assertEqual(an.plan(st, "c", False, True), "nothing")
        self.assertEqual(an.plan(dict(st, outcome=an.INCOMPLETE), "c", False, True, now=86401 + 3600), "run")
        self.assertEqual(an.plan(dict(st, outcome=an.FAILED), "c", False, True), "run")

    def test_model_lookups(self):
        out = "\x1b[32m  ✓ bert\x1b[0m\n  ✗ x → not found\n  ✗ y → timeout\n  ⚠ z\n"
        self.assertEqual(an.model_lookups(out.encode()), (4, 2))

    def test_ai_model_rows(self):
        bom = {"metadata": {"component": {
            "name": "bert", "version": "abc", "purl": "pkg:huggingface/google/bert@abc",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
            "authors": [{"name": "someone"}],
            "modelCard": {"modelParameters": {"task": "fill-mask", "datasets": [{"ref": "d1"}]}},
            "evidence": {"occurrences": [{"location": "a.py", "line": 3}, {"location": "a.py", "line": 3}]}}},
            "components": [{"bom-ref": "d1", "name": "wiki"}],
            "vulnerabilities": [{"id": "V1", "source": {"name": "s", "url": "https://h/o/r/blob/main/x/y.bin"},
                                 "ratings": [{"severity": "suspicious", "source": {"name": "picklescan"}}],
                                 "description": "Bad pickle. It runs code."}]}
        row, f = an.ai_model_rows(json.dumps(bom).encode(),
                                  json.dumps({"score": 0.5, "missingRequired": ["BOM.x"]}).encode())
        self.assertEqual(row["model_id"], "pkg:huggingface/google/bert")
        self.assertEqual(json.loads(row["datasets"]), ["wiki"])
        self.assertEqual(json.loads(row["found_in"]), ["a.py:3"])
        self.assertEqual(json.loads(row["missing"]), ["x"])
        self.assertNotIn("someone", row["ai_bom"])
        self.assertEqual((f[0]["severity"], f[0]["location"], f[0]["title"], f[0]["subject"]),
                         ("high", "x/y.bin", "Bad pickle.", "bert"))

    def test_revision_not_hash(self):
        sha1 = {"alg": "SHA-1", "content": "c0ffee"}
        sha256 = {"alg": "SHA-256", "content": "ab" * 32}
        bom = {"metadata": {"component": {"name": "bert", "version": "c0ffee", "hashes": [sha1, sha256],
                                          "properties": [{"name": "huggingface:private", "value": "false"}]}},
               "components": [{"name": "wiki", "hashes": [dict(sha1, content="d00d")]},
                              {"name": "kept", "hashes": [sha1],
                               "properties": [{"name": an.REVISION_PROPERTY, "value": "already"}]},
                              {"name": "none"}]}
        doc = json.loads(an.revision_not_hash(json.dumps(bom).encode()))
        model = doc["metadata"]["component"]
        self.assertEqual(model["hashes"], [sha256])
        self.assertEqual(model["properties"][-1], {"name": an.REVISION_PROPERTY, "value": "c0ffee"})
        self.assertEqual(model["version"], "c0ffee")
        wiki, kept, none = doc["components"]
        self.assertNotIn("hashes", wiki)
        self.assertEqual(wiki["properties"], [{"name": an.REVISION_PROPERTY, "value": "d00d"}])
        self.assertNotIn("hashes", kept)
        self.assertEqual(kept["properties"], [{"name": an.REVISION_PROPERTY, "value": "already"}])
        self.assertEqual(none, {"name": "none"})
        self.assertIsNone(an.revision_not_hash(json.dumps({"metadata": {"component": {"hashes": [sha256]}}})))
        self.assertIsNone(an.revision_not_hash(b"not json"))
        self.assertIsNone(an.revision_not_hash(b"[1]"))

    def test_revision_not_hash_leaves_odd_shapes_alone(self):
        # T2022's LOW: one odd file fails alone (CC-131), it does not stop the run.
        sha1 = {"alg": "SHA-1", "content": "c0ffee"}
        for doc in ({"metadata": [1], "components": [{"hashes": [sha1]}]},
                    {"metadata": "x"},
                    {"components": 5},
                    {"components": {"a": {"hashes": [sha1]}}}):
            self.assertIsNone(an.revision_not_hash(json.dumps(doc).encode()), doc)

    def test_missing_hashes_say_why(self):
        # CC-133: the three reasons a model's hashes are missing.
        score = json.dumps({"score": 0.5, "missingRequired": ["BOM.metadata.component.hashes", "BOM.x"]}).encode()
        rev = {"name": an.REVISION_PROPERTY, "value": "c0ffee"}
        cases = [
            ([], "Hugging Face not reached: the digests come from its file list"),
            ([rev], "Hugging Face's file list not read"),
            ([rev, {"name": an.WEIGHT_FILES_PROPERTY, "value": "0"}], "no weight file in Hugging Face's file list"),
            ([{"name": an.WEIGHT_FILES_PROPERTY, "value": "0"}], "no weight file in Hugging Face's file list"),
        ]
        for props, why in cases:
            bom = {"metadata": {"component": {"name": "bert", "properties": props}}}
            row, _ = an.ai_model_rows(json.dumps(bom).encode(), score)
            self.assertEqual(json.loads(row["missing"]), ["metadata.component.hashes (%s)" % why, "x"])

    def test_run_ai_models_scores_the_rewritten_file(self):
        bom = {"metadata": {"component": {"name": "bert", "version": "c0ffee",
                                          "hashes": [{"alg": "SHA-1", "content": "c0ffee"}]}}}
        seen = []

        def run(argv, *_a, **_k):
            if argv[1] == "scan":
                with open(os.path.join(argv[4], "m" + an.AIBOM_SUFFIX), "w") as fh:
                    json.dump(bom, fh)
                return b"", b""
            with open(argv[2]) as fh:
                seen.append(json.load(fh))
            return json.dumps({"score": 0.5}).encode(), b""

        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        job = types.SimpleNamespace(work=work.name, tree=work.name, cancel=None, timeout_left=lambda: 60)
        with mock.patch.object(an.tools, "run", side_effect=run):
            res = an.run_ai_models(job)
        self.assertNotIn("hashes", seen[0]["metadata"]["component"])
        self.assertIn(an.REVISION_PROPERTY, res.outputs["ai-models"][0]["ai_bom"])
        self.assertEqual(res.outputs["ai-models"][0]["revision"], "c0ffee")

    def test_usage_rows(self):
        pkgs = an.pypi_packages(SYFT)
        doc = {"components": [{"bom-ref": "otdots-pkg-0", "purl": pkgs[0]["purl"]},
                              {"name": "json", "description": an.STDLIB_DESCRIPTION}]}
        rows, looked, failed = an.usage_rows(pkgs, json.dumps(doc).encode(),
                                             b"LOOKUP-FAILED urllib3\nSKIPPED-LARGE x\n")
        self.assertEqual([(r["name"], r["usage"]) for r in rows],
                         [("requests", "used"), ("urllib3", "unused"), ("json", "stdlib")])
        self.assertEqual((looked, failed), (2, 1))
        self.assertEqual(rows[0]["package_id"], "pkg:pypi/requests@2.31.0")

    def test_iac_result_refuses_other_kinds(self):
        with self.assertRaises(ValueError):
            an.iac_result(json.dumps({"findings": [{"kind": "model-file"}]}).encode())
        r = an.iac_result(json.dumps({"entrypoints": 2, "lookups": 3, "failed_lookups": 1,
                                      "findings": [{"kind": "iac-weakness", "severity": "odd"}],
                                      "dependencies": [{"module": "m", "where": ["b", "a"]}]}).encode())
        self.assertEqual(r.outputs["ansible-findings"][0]["severity"], "unknown")
        self.assertEqual(r.outputs["ansible"][0]["where"], '["a", "b"]')
        self.assertIn("2 playbooks or roles checked; advisories looked up for 2 of 3", r.words)

    def test_ansible_names(self):
        self.assertTrue(an._ansible_name("/r/roles/x/tasks/main.yml"))
        self.assertTrue(an._ansible_name("/r/site.yml"))
        self.assertTrue(an._ansible_name("/r/ansible.cfg"))
        self.assertFalse(an._ansible_name("/r/docker-compose.yml"))

    def test_cut(self):
        self.assertTrue(an.cut("é" * 5000).endswith("…"))
        self.assertLessEqual(len(an.cut("é" * 5000).encode()), an.MAX_FIELD)


class Manifest(unittest.TestCase):
    """Every column a module writes is one its output declares."""

    def test_columns(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "connector.json")) as fh:
            m = json.load(fh)
        outs = {}
        for a in m["addresses"]:
            for o in a.get("outputs") or []:
                outs[o["name"]] = {c["name"] for c in o["columns"]}
        stamp = {"scan_xuid", "source_url"}
        self.assertEqual(set(scan.package_rows(SYFT, [])[0]) | stamp, outs["packages"])
        self.assertEqual(set(scan.vulnerability_rows(GRYPE)[0]) | stamp, outs["vulnerabilities"])
        self.assertEqual(set(an.status_row("ansible", "ok")) | stamp, outs["analysers"])
        self.assertEqual({"packages", "relationships", "metadata", "vulnerabilities", "ai-models",
                          "ai-findings", "python-usage", "ansible", "ansible-findings", "analysers"},
                         set(outs))


if __name__ == "__main__":
    unittest.main()
