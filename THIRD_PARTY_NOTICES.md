# Third-party notices

This repository holds the connector's own source code (LGPL-3.0-or-later, see `LICENSE`).
`build.sh` downloads and builds the programs below from pinned, checksum-verified sources
(`buildsrc/versions.env`) and bundles them into the connector package. Each program keeps
its own licence; `build.sh` writes every licence text and the source location into
`LICENSES/third-party/` of the build.

| Component | Version (pinned) | Licence | Source |
|---|---|---|---|
| Syft | 1.48.0 | Apache-2.0 | https://github.com/anchore/syft |
| Grype | 0.116.0 | Apache-2.0 | https://github.com/anchore/grype |
| AIBoMGen CLI (patched, `buildsrc/patches/aibomgen-cli-otdots.patch`) | 0.3.0 | AGPL-3.0 | https://github.com/idlab-discover/aibomgen-cli |
| SBOM-Augmentor (patched, `buildsrc/patches/augmentor-otdots.patch`) | commit 40e901c | GPL-3.0 for non-commercial use; commercial use needs the authors' permission | https://github.com/CRA-tools/SBOM-Augmentor |
| scansible / DependencyPatternMatcher | commit 1532ed1 | GPL-3.0 for non-commercial use; commercial use needs the authors' permission | https://github.com/softwarelanguageslab/scansible |
| Eclipse Temurin JRE | 17.0.21+9 | GPL-2.0 with Classpath Exception | https://adoptium.net |
| CPython | 3.13.18 | PSF-2.0 | https://www.python.org |
| uv | 0.13.9 | Apache-2.0 or MIT | https://github.com/astral-sh/uv |
| go-git and the other Go modules of `buildsrc/fetch` | see `buildsrc/fetch/go.mod` | Apache-2.0, BSD and MIT | https://github.com/go-git/go-git |
| `src/otconn_sdk.py` (from the OtDots connector template) | — | MIT-0 (`LICENSES/otconn-sample.txt`) | — |

The patch files under `buildsrc/patches/` are changes to the projects they patch and are
licensed under those projects' licences (AGPL-3.0 and GPL-3.0).

## Data sources

At run time Grype downloads its vulnerability database from Anchore
(https://github.com/anchore/grype-db), built from public advisories such as the NVD,
GitHub Security Advisories and the Linux distributions' security trackers; their own terms apply.
