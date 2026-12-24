# Developing the connector

For people who build, change, test or sign the connector. To use it you need nothing from this
page: the CRACY installer builds and installs it for you (see the [README](../README.md)).

An imported OtDots connector type, `otdots.sbom` 1.2.14 (connector contract 2 since
1.2.0). It lists the packages of git repositories and registry images with
**Syft**, reads uploaded CycloneDX and SPDX documents (`sbom` targets),
matches them against known vulnerabilities with **Grype**, and can run the
CRACY analysers on repositories (Horizon project): **AI models** (AIBoMGen),
**Python usage** (SBOM-Augmentor) and **Ansible** (scansible). It takes the
place of the platform's former built-in Syft and Grype connections; nothing
is carried over from them (there were no deployments to carry).

Licence: LGPL-3.0-or-later ([LICENSE](../LICENSE)). The connector SDK file `src/otconn_sdk.py`
comes from `otconn new` under MIT-0 ([otconn-sample.txt](../LICENSES/otconn-sample.txt)). The bundled programs and
their licences are listed in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md); `build.sh` writes
each licence text into `LICENSES/third-party/`.

## Requirements

- **OtDots runtime.** The connector is an imported connector type for an OtDots installation
  (connector contract 2); it does not run on its own. The installation's licence must include
  imported connector types, and the type is imported in the install's first organisation.
- To build: Docker (no sudo), curl, sha256sum and Python 3.8+.

## Build, sign and import it by hand

The CRACY installer needs none of these steps. They are for an OtDots installation made another
way, or for your own changed version.

No ready-made packages are published: you build the connector and import it yourself.
The packages you build are signed with your own key, so the import says **Not from
OtDots: signed by <your key id>**; that is expected.

1. **Get `otconn`**, the OtDots connector tool (Linux, amd64 or arm64):
   download it from the [releases of otdots-deploy](https://github.com/otdots/otdots-deploy/releases).
   Check its SHA-256 against the `SHA256SUMS` file published with it.
2. **Clone this repository** at a release tag:

   ```
   git clone --branch <tag> https://github.com/CRA-tools/CRACY-SBOM-Connector.git
   cd CRACY-SBOM-Connector
   ```

3. **Make your signing key**, once (it stays on your machine; never commit it):

   ```
   otconn keygen --name <publisher>
   ```

4. **Build and package** both architectures (about 10 minutes the first time; see
   [Build, test, package](#build-test-package)):

   ```
   otconn package . --key ~/.config/otconn/<publisher>.key --arch amd64,arm64
   ```

   This writes `dist/otdots.sbom-<version>-linux-amd64.otconn` and `-linux-arm64.otconn`.
5. **Import** them: in the install's first organisation open **Settings → Connector types →
   Import → Choose files**, choose the packages, check the preview and press **Import**. An
   install whose import policy is *Only OtDots' and our own* needs your public key
   (`~/.config/otconn/<publisher>.pub`) entered in that policy first.
6. Install the version on an edge and create a connection of type `otdots.sbom`.

## Pinned tool versions

All are pinned with checksums in `buildsrc/versions.env`:

| Tool | Version |
|---|---|
| Syft | 1.48.0 |
| Grype | 0.116.0 |
| AIBoMGen CLI | 0.3.0 (patched) |
| SBOM-Augmentor | commit 40e901c (patched) |
| scansible | commit 1532ed1 |
| Eclipse Temurin JRE | 17.0.21+9 |
| CPython | 3.13.18 |
| uv | 0.13.9 |
| Go (build image) | 1.26 |

## What it does

A connection holds **targets**, one per repository, image or uploaded SBOM
(one address model, `stream`; `url_type` says which). An `sbom` target's
`document` is contract 2's file field: the edge keeps the upload (at most
20 MB, `.json`, `.xml` or `.spdx`) and gives its path read-only. Its scan
converts the document with `syft convert` (packages, relationships) and
keeps it as a repository's SBOM is kept, matches the uploaded document itself with
Grype (`grype sbom:<path>`) and publishes on the same
outputs, `source_url` `sbom:<target id>/<file name>` (unique per target:
two uploads both named `bom.json` stay two sources). Its Run scan is the
re-match (`scan_type` `rematch`): packages and relationships come from the
stored package list, without a new conversion, and Grype matches the uploaded
document again (vulnerabilities on); its analysers read "runs on
repository targets only".

**An SPDX document's root is not a package** (1.2.3).
An SPDX document names the one element it is about: the element it
`DESCRIBES` (the relationship, `DESCRIBED_BY`, or `documentDescribes`).
Syft lists that element as one more package; the SBOM app's export names its
repository so, without a version. The connector leaves it out of the
packages, their count and Grype's rows, but only when it has no version
(`versionInfo`/`PackageVersion` absent, empty or `NOASSERTION`). A described
element with a version, such as a build tool's file about log4j-core 2.14.1,
stays a package with its vulnerabilities. A document that
describes several elements keeps them all, and a CycloneDX
`metadata.component` is never a package. A package list stored before 1.2.3
keeps its root until the target's next re-match. A JSON document nested too
deeply to read fails its scan with "the document nests too deeply to read"
(1.2.6).

For a repository target the connector:

1. reads the repository's head commit (`otdots-fetch head`, no clone);
2. when the commit is new, or nothing is stored: clones it shallowly
   (`otdots-fetch`, a go-git client: the edge need not have git), lists the
   packages with Syft and stores the minimised SBOM under
   `OTCONN_DATA_DIR`. When only Grype's database changed it **re-matches** the
   stored SBOM without cloning (`scan_type` `rematch`);
3. matches the SBOM with Grype against the edge's shared, read-only copy of
   Grype's vulnerability database (below);
4. sends rows to its outputs, then runs the analysers the target has on.

**A repository whose only Python package list is a `pyproject.toml`** (1.2.11).
Syft reads no `pyproject.toml`, so a
repository with one at its top (a regular file) and none of the lock files
Syft reads there (`uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`,
`pylock.toml`, `pylock.*.toml`, any `*requirements*.txt`) is first resolved
by the bundled uv (`tools/uv`): `uv pip compile pyproject.toml` with
`--no-build --no-sources`, no uv configuration and no Python download, into
a folder of the scan's work folder beside the checkout (the analysers copy
the checkout and never see it); Syft reads that folder too. Only
`[project].dependencies` are resolved. What to know:

- **Resolved, not locked.** Each such package's `location` (the SBOM app's
  *FOUND IN*) is *resolved from pyproject.toml, not locked by the repo*, and
  the stored package list keeps them (reader `otdots-pyproject-resolver`), so
  a re-match and the Python usage analyser see them. They are the versions
  PyPI gives today for the ranges, not what anyone deployed.
- **One Python and one platform.** They are resolved for Python 3.13 on Linux
  x86_64 on every edge, so two edges give the same list; another Python or
  platform may resolve others (CUDA packages may appear).
- **The names go to PyPI** (pypi.org and files.pythonhosted.org), a private
  repository's internal names included, and a name someone registered on PyPI
  is resolved as that package.
- The scan's own row says how many packages were resolved and the above. When
  they cannot be resolved (PyPI unreachable, no solution, a dependency with no
  wheel for 3.13, dynamic dependencies, 120 s or the scan's limit when lower)
  the scan goes on without them and its row is still ok, its words *Python
  packages not resolved from pyproject.toml:* and why (*PyPI could not be
  reached* when uv could not connect — a name lookup, a refused or dropped
  connection, a time-out, a certificate it does not trust, a proxy refusing
  the tunnel; otherwise uv's last line, as for a file PyPI answered with a
  404 or whose hash does not match).
- **Direct URL dependencies are refused** (1.2.12). When an entry of
  `[project].dependencies` names a URL (`name @ https://…`, `git+…`,
  `file:…`), uv is not run, since it would fetch from wherever the URL
  points: the words are *pyproject.toml names direct URL dependencies, which
  are not fetched:* and their names. Refused, not skipped: the rest alone
  would silently lack those packages and what they pull in. The bundled
  CPython 3.13 reads `pyproject.toml` for this (its `tomllib`, not the edge's
  own Python), under uv's own time limit (1.2.13); a file it cannot read gives *pyproject.toml could not be
  read:* and why, and is not resolved either.

`tests/harness.pyproject.json`, copied over `tests/harness.json` for an
`otconn test` run, scans BERTopic (only a `pyproject.toml`) with Python
usage on: confined on 2026-12-17, 79 packages (75 resolved, 4 GitHub
Actions) and 91 Python usage rows.

Scans run every `poll_interval_sec` (default a day; 0 = only on **Run
scan**), one target at a time. **Run scan** (an action per target) scans at
once and runs the analysers again; while a scan of that target runs it is refused
(*a scan of <address> is already running: its result shows when it ends*, 1.2.14),
and once its result is out and only the analysers run it replaces them. Nothing is rescanned while commit,
database and settings are unchanged. A restart keeps each target's
schedule (1.2.6): a target is due when the interval since its
last scan ends (a scan that keeps its result counts); one never scanned, or
added or changed while the connector runs, scans at once, and so does one whose
scan the restart cut short or that was waiting for its turn (the platform
restarts the connector on every save, Add Repo included; since 1.2.7, a scan that ends well while the stop waits for it is not scanned again,
and one still running when that 8-second wait ends is not marked), and every target
scanned with `vulnerabilities` set otherwise. A save that changes only a
target's secret keeps its schedule (**Run scan** scans it at once), and a
restart sends no stored rows again: they reached the host when scanned. A target whose last
scan failed is due a poll interval after its last good scan. A runtime that
ends without a stop (a crash, missed health checks, its memory limit) marks
nothing: a target whose scan it cut short, or whose **Run scan** was waiting,
keeps its old schedule, and **Run scan** is pressed again. So does a scan
that outlasts a stop's 8-second wait: the stop leaves it unmarked (it may yet
write its own state), so if the runtime then ends it before it finishes, its
target keeps its old schedule; the targets waiting behind it are still marked
and scan at once.

### Outputs

| Output | Rows |
|---|---|
| `packages` | one per package: pkg_id, name, version, type, language, licenses (JSON list), location |
| `relationships` | package → package: dependency-of, contains, depends-on (both ends known) |
| `vulnerabilities` | one per package and vulnerability: id (CVE first), severity, score, fixed version, published date, … |
| `metadata` | one per scan: url_type, scan_at (ms), totals, commit, scan_type (full / rematch), vuln_status (1.2.2: matched / waiting / predates / off; `total_vulns` only when matched) |
| `ai-models`, `ai-findings` | AIBoMGen's models (minimised AI BOM, completeness) and its findings |
| `python-usage` | each PyPI package: used / unused / not-checked, and the standard-library modules used |
| `ansible`, `ansible-findings` | scansible's module dependencies and its weaknesses (Debian advisories) |
| `analysers` | one per analyser: ok / skipped / failed / queued / off, the words, the commit it ran on |
| | and the scan's own row, `analyser` `scan` (1.2.1): `failed` with why the scan failed (the fetch, Syft, Grype, the time limit, or a refused address when the target starts; secret values and URL credentials replaced by `***`; since 1.2.4 no path of the edge: the uploaded document's path reads as its file's name, a path in the scan's copy of the source as the path within the source (the copy itself as the source's address), any other absolute path of the edge as its last name, each also when quoted in its resolved form (a symlink or a `..`, since 1.2.5; secrets are replaced first), URLs, image references and a server's path quoted without its host untouched, the connection's log keeping the full words; cut at 4096 bytes), or `ok` once a scan's rows are out; a fresh `scan_xuid` each, never kept or replayed. Since 1.2.14 `scanning` comes first when a scan starts, its `words` the scan time limit in seconds, and a scan cancelled before its result (a stop, a changed or removed target) says `cancelled`; a target refused when it starts says only `failed`, and one waiting for its turn says nothing. An analyser whose source fetch fails says so on its own row. |

Every row carries `scan_xuid` and `source_url`. `metadata.url_type` says
`github` / `docker` / `sbom`, the words of the platform's former built-in Syft connection.

### Settings

Connection: `timeout_sec` (one scan, 30–7200 s), `analyser_timeout_sec`,
`retain_days` (stored SBOMs), `vulnerabilities` (on/off). Target: `url`,
`url_type` (`repository` | `image` | `sbom`), `document` (`sbom` only, a
file), `name`, `poll_interval_sec`, `token`
(secret, private repositories), `registry_username`, `registry_password`
(secret), `ai_models`, `python_usage`, `ansible`.

Targets are checked before anything is fetched (`src/sbom/policy.py`): https
only, no credentials in the URL, no query, no `localhost`, and no loopback,
link-local, cloud-metadata, shared (CGNAT) or other reserved address; images
only from a registry (no `docker-archive:` and the like). The connector reaches the public internet on
port 443 only (manifest `network.public`). A private network address or an
internal name is left to the edge's egress guard: it refuses them, except, on
an installation with a single organisation and for a package signed with one of the install's own keys,
the install's internal git hosts (`OTDOTS_SCAN_INTERNAL_GIT_HOSTS`). Loopback,
link-local and cloud-metadata addresses are refused by the connector itself.

### The vulnerability database

No database ships in the package, and no connection keeps one. The manifest
declares `shared_data`: the edge runs
`bin/update-db` once a day outside every organisation (only
`grype.anchore.io:443`, at most 8192 MB), which runs `grype db update` with
`GRYPE_DB_CACHE_DIR=$OTCONN_SHARED_STAGING`; the edge then makes that the
copy (about 3.6 GB) that every connection of this release on the edge
reads, in every organisation, read-only.

- **A scan** runs Grype with `GRYPE_DB_CACHE_DIR` set to the copy
  `$OTCONN_SHARED_DIR` names when the scan starts, and
  `GRYPE_DB_AUTO_UPDATE=false`, so each scan uses the newest copy and its
  build time and matches come from the same one; a new copy re-matches
  stored SBOMs at their next scan (`rematch`). SBOMs and findings stay in
  the connection's own `OTCONN_DATA_DIR`.
- **Upgrading from 1.0.0:** 1.0.0 kept its own database in each
  connection's state folder (`grype-db/` and its `.next`, `.old` and
  `.checked`, about 3.6 GB); `init` removes them. A `vulndb-import/` folder an
  operator filled is left alone and no longer read: the connection's log
  says so once per start, and it can be deleted (the shared copy replaces
  it, CUSTOM-D19).
- **Gone in 1.1.0, and why:** the setting `vuln_db_update_hours` and the
  `vulndb-import/` folder. With one copy per edge a connection no longer downloads or loads a database: the updater's
  schedule is the manifest's `shared_data.every`, set by the publisher, and
  an air-gapped edge's copy is loaded once by its operator
  (`connector-shared-load`, below), never per connection. Only the edge
  writes the copy (CUSTOM-D19), so nothing a connection's settings or folder
  holds may change it; the connector reads no `vuln_db_update_hours`.
- **No copy yet** (the edge shows "waiting for its shared data"): scans run
  without `vulnerabilities` rows, and their `metadata` row says
  `vuln_status: waiting` with no `total_vulns`, so no reader takes it for a
  clean 0. As soon as a copy appears behind `$OTCONN_SHARED_DIR` (the
  worker looks on each 2-second tick for a new folder holding
  `6/vulnerability.db`), every target scanned without one is matched again
  from its stored package list, not at its next poll a day away (1.2.2:
  on an empty edge the first scans ran before the updater's
  first download ended and read 0 vulnerabilities for a day). A copy Grype
  rejects also reads `waiting`, and is tried again at the next swap, also
  after a restart (1.2.7: the store keeps the copy; a target
  kept by 1.2.6 is matched once more against the copy at hand). A target
  scanned without a copy is matched as soon as the edge has one, also after a
  restart. A
  failed update keeps the previous copy; the edge says so beside the
  connection's status. A target 1.2.0 or 1.2.1 kept is matched once more after the
  upgrade, to say its `vuln_status`.
- **An edge that predates shared data** gives no `OTCONN_SHARED_DIR`: with
  `vulnerabilities` on the link is down, "this edge predates shared data:
  …", and scans run without vulnerabilities (`vuln_status: predates`;
  with `vulnerabilities` off, `off`).
- **Air-gapped edges:** the operator loads a copy, `datumedge
  connector-shared-load --id otdots.sbom --version 1.2.14 --file <archive>`;
  the archive holds what the updater writes (Grype's `6/` folder).
- **Published date:** Grype's JSON report carries no publication date, so
  each `vulnerabilities` row's `published_date` comes from the same pinned
  copy Grype matched against: its `6/vulnerability.db`, opened read-only
  with Python's `sqlite3`, table `vulnerability_handles` — the earliest
  `published_date` stored under the row's id (CVE first), else under the id
  Grype matched (a GHSA, say). It is the UTC day, `YYYY-MM-DD` (a `String`
  column); `""` when the copy has
  none for that id or cannot be read (the scan still publishes its rows; why
  the dates are missing is logged once per copy while the connector runs, not on each scan; the copies are remembered in memory, so a restart logs it again). Rows a 1.1.0 scan stored and
  re-sends after an upgrade have no `published_date` until the next scan.
- **Its date and size, reported** (1.2.14, for the SBOM app's Feeds page): the connection offers one value address,
  `{"name":"vulnerability-database"}`. Its value is one JSON text,
  `{"built":"…","rows":n,"reason":"…"}`: `built` is the build time `grype db
  status` gives for the copy `$OTCONN_SHARED_DIR` names, `rows` the number of
  vulnerability records in it (`vulnerability_handles`, counted once per copy),
  `reason` why one of them is missing, in words, else `""`. With no usable copy
  `built` is `""` and `rows` null: "the edge is still waiting for its first copy
  of the vulnerability database", what Grype says of a copy it rejects, or the
  sentence for an edge that predates shared data. No path of the edge is in it.
  It is pushed at each start, and when the edge has another copy or the
  outcome changes; the edge drops it where no tag is bound to it. The edge also
  reads it (`read`, the value last told) as soon as a tag is bound, so one bound
  later has it at once, and then at the tag's poll interval, never more often
  than hourly (`min_poll_ms`); give the tag a day. A copy that could not be read
  is tried again every 10 minutes. It runs beside the scans, so a long scan
  does not hold it back, and it says the same with *Match vulnerabilities* off.
- **Building without internet:** `otconn package --shared-from <dir>` checks
  an existing copy instead of running the updater.

`document` is tied to Kind `sbom` by `x-file`'s `when` (contract 2): the
edge asks for it, and allows it, only on an `sbom` target, whose `url` and
token go unused; the label `{url}{document}` names a target by its URL or its
file's name. The connector checks the same itself and refuses in words a
target that slips past ("file needed: upload a CycloneDX or SPDX document";
"a repository or image target takes no document: ...").

## Layout

```
connector.json          manifest (contract 2)
bin/connector           entry point: python3 (3.8+, stdlib only) runs src/sbom
src/otconn_sdk.py       the contract SDK (from otconn new, plus rows() and a thread-safe send)
src/sbom/               connector.py (contract), scan.py (Syft/Grype, rows), analysers.py,
                        store.py (OTCONN_DATA_DIR), policy.py, repo.py, tools.py,
                        pyresolve.py (a pyproject.toml-only repository, uv),
                        otdots_scansible.py (scansible adapter, runs in the bundled Python)
build.sh, buildsrc/     builds tools/ for one architecture (pinned in buildsrc/versions.env)
tests/                  unit and contract tests (tests/run), harness input for otconn test
```

## Build, test, package

Needs Docker (no sudo), curl, Python 3.8+ and Go-free hosts: everything is
built in pinned containers. Downloads are cached in
`~/.cache/otdots-sbom-connector`.

```
./build.sh amd64            # or arm64: tools/ and LICENSES/third-party/ (~10 min first, seconds after)
tests/run                   # unit tests + the contract over a socket pair
SBOM_REAL_GRYPE=1 tests/run # also: the bundled Grype downloads its database and matches
                            # from it made read-only, as the edge leaves it (about a minute)
otconn test .               # the platform's harness: Validate, init/health/test, start one public
                            # repository, press run_scan, check its rows against the outputs' columns
otconn package . --key ~/.config/otconn/<name>.key
                            # dist/otdots.sbom-<version>-linux-<arch>.otconn, amd64 and arm64
```

On an edge the connector runs confined: no `setsid`/`setpgid`, `bind`,
`listen`, UDP or Unix sockets (socket pairs only), DNS over TCP. Programs it
starts are stopped by walking `/proc`, not by process group. A full scan with
all three analysers was run confined through the edge's launcher and egress
guard (a scratch driver outside this repository) with nothing refused.

Syft, Grype and AIBoMGen are built from their tagged sources with
`CGO_ENABLED=1` against glibc, so name lookups go through the
edge's resolver. The JVM analysers are built as `scan-analysers.sh` built them
in the platform, in the pinned sbt image. arm64 is cross-compiled.

## Platform notes

- The OtDots connector sandbox refuses `setsid` and `setpgid`, so the connector
  starts no new sessions or process groups.
- `otconn test` runs the Grype database updater and hands its copy to the
  connection as `OTCONN_SHARED_DIR`, so `tests/harness.full.json` gets
  `vulnerabilities` rows from it.
- **Packages carry no symlinks and at most 20,000 entries**: the Ansible
  collections ship as one zip, and bundled files are copied. The zip is
  unpacked by `src/sbom/unpack.py`: one thread per runtime, started from
  `start`; into `cache/scansible-collections/<version>/` in the state folder,
  beside `data/`; through `.unpacking`, emptied first and renamed into place;
  skipped when that version's folder is there, other versions' folders deleted
  first. An Ansible scan waits for it until the analyser's time runs out and
  then says "still preparing"; the other analysers do not wait.
- A stream output bound to a TableSpace on the connection's Inbound tab fills
  it after a scan.

Known upstream behaviour: AIBoMGen prints every model it could not find as
"no BOM written" yet sometimes writes a thin AI BOM for some of those names
(how many depends on Hugging Face's answers). Such BOMs become `ai-models`
rows, as they did in the platform's former built-in analyser.

AIBoMGen also records Hugging Face's `sha`, the model's or dataset's commit
id, as a hash with Algorithm SHA-1, although it is no digest of any file, and
its completeness score credits it. Since 1.2.8 the
connector rewrites each AI BOM before scoring it: a SHA-1 entry leaves
`hashes` and becomes the property `huggingface:revision` (the revision stays
in `version` and `purl`), so the score drops by that field's weight and
`missing` may name the hashes.

Since 1.2.10 AIBoMGen is built with
`buildsrc/patches/aibomgen-cli-otdots.patch`: the hashes are the SHA-256
digests Hugging Face's file list gives (`lfs.oid`) for the model's weight
files (`.safetensors`, `.bin`, `.gguf`, `.onnx`, `.pt`, `.pth`, `.h5`) and
for each dataset's files at the dataset's commit, in path order, at most 100,
with the number of such files as `huggingface:weight-files` or
`huggingface:data-files` (written only when the list was read; `N+` when
AIBoMGen's ten pages of the list did not hold all of it). Nothing is
downloaded on the edge. When the model's hashes are missing, `missing` says
why: `Hugging Face not reached` (no `huggingface:revision`, as on an offline
edge), `Hugging Face's file list not read`, or `no weight file in Hugging
Face's file list`. The text of the report to AIBoMGen's maintainers is
`buildsrc/patches/aibomgen-cli-otdots.upstream.md`.
