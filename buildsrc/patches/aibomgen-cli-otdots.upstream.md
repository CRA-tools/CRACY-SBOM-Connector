# Report for idlab-discover/aibomgen-cli (text only, not filed)

The text below is meant for an issue at https://github.com/idlab-discover/aibomgen-cli.
It has not been filed yet.
The patch it offers is `aibomgen-cli-otdots.patch` beside this file (against
v0.3.0, commit 9490399fe0423f8ac0ed4bff28446cd59a3baad4).

---

**Title:** Component hashes hold the Hugging Face commit id as SHA-1, not a digest of the model files

**What happens (v0.3.0)**

For a model, `metadata.component.hashes` gets one entry `{"alg": "SHA-1", "content": <sha>}`,
where `<sha>` is the `sha` field of `GET /api/models/{id}`: the commit id of the model's Git
repository on Hugging Face (`internal/metadata/fields_component.go`, the `ComponentHashes` spec,
and `applyHash`). Datasets get the same from `GET /api/datasets/{id}`
(`internal/metadata/fields_dataset.go`, `DatasetHashes`). The completeness score credits the field
(weight 1.0 for a model, 0.5 for a dataset).

A commit id identifies a revision; it is not a digest of any file. A reader of the AI-BOM who
checks a downloaded `model.safetensors` against the component's hashes cannot match it, and a
CycloneDX consumer that treats `hashes` as integrity data is told the bytes were recorded when they
were not. The input placeholder already reads "SHA-256 hash value".

**What we suggest**

1. Record the commit id as what it is: a property (we use `huggingface:revision`); it is already in
   `version` and `purl`. It should not be a hash, and the score should not credit it.
2. Record real digests. Hugging Face publishes the SHA-256 of every Git LFS file in the expanded
   tree (`GET /api/models/{id}/tree/{revision}?expand=true&recursive=true`, field `lfs.oid`), which
   AIBoMGen already fetches for the security scan. Writing one `SHA-256` hash per weight file
   (`.safetensors`, `.bin`, `.gguf`, `.onnx`, `.pt`, `.pth`, `.h5`), in path order, costs no extra
   request for a model. For a dataset, the tree at the dataset's commit gives the same for its data
   files (one more request per dataset). Nothing has to be downloaded.
3. Say how many files the hashes cover (we write `huggingface:weight-files` /
   `huggingface:data-files`, and cap the hashes at 100 per component), so a reader can tell "list
   read, no weight file" from "list not read" and a capped list from a complete one. `fetchTree`
   stops after `maxTreePages` pages without saying so; the patch marks the last entry of a cut list
   (`SecurityFileEntry.Truncated`) and the count then reads `N+`.

**Our patch**

The attached patch does part 2 and 3 and keeps today's SHA-1 entry first, because we move it to the
property after the scan in our own wrapper (part 1). Upstream, part 1 would replace the SHA-1 entry
in `applyHash` with `setProperty(c, "huggingface:revision", sha)`. The patch adds `LFSInfo` to
`SecurityFileEntry`, the cut-list mark, `DatasetTreeFetcher.FetchRevision`, a `datasetTree` fetcher, the dataset tree
in `DatasetSource`, and tests (`internal/metadata/fields_digests_test.go`,
`internal/fetcher/tree_lfs_test.go`,
`TestBuildFromModelIDs_DatasetDigestsAtItsCommit`). `go test ./...` passes with it.

Example (BAAI/bge-small-en-v1.5 at 5c38ec7c405ec4b44b94cc5a9bb96e735b38267a), hashes after the patch:
`model.safetensors` 3c9f31665447c8911517620762200d2245a2518d6e7208acc78cd9db317e21ad,
`onnx/model.onnx` 828e1496d7fabb79cfa4dcd84fa38625c0d3d21da474a00f08db0f559940cf35,
`pytorch_model.bin` 84868a67d847f7f37d1df745b73a4c20b5bc0a797c87a23b265f8a0131728b88,
with `huggingface:weight-files` = 3.
