# CRACY SBOM Connector

**As a user, you have nothing to do here.** This connector does the scanning for the
[CRACY SBOM App](https://github.com/CRA-tools/CRACY-SBOM-App). The CRACY installer builds it on
your machine, and you import it together with the app.

To install, use, update or remove CRACY, follow the
[README of the CRACY SBOM App](https://github.com/CRA-tools/CRACY-SBOM-App#readme).

## What it does

- Lists the software packages inside Git repositories and container images.
- Reads the SBOM files you upload (CycloneDX and SPDX).
- Finds the known vulnerabilities of those packages.
- If you turn it on, looks deeper into a repository: the AI models it uses, the Python packages
  it really uses, and its Ansible modules.

## Maintainers

- Sadaiyandi Ramadoss (LSEC) — <sadaiyandi.ramadoss@leadersinsecurity.org>, GitHub `sada-otdots`
- Suruthi Pandian (LSEC) — <suruthi@leadersinsecurity.org>, GitHub `suruthipandian`

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Contributing

To build, change, test or sign the connector, see [docs/DEVELOPING.md](docs/DEVELOPING.md).
See also [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).
Releases follow [Semantic Versioning](https://semver.org/) and are tagged `vMAJOR.MINOR.PATCH`.

## Licence

LGPL-3.0-or-later: see [LICENSE](LICENSE) (the GNU LGPL v3) and [LICENSE.GPL-3.0](LICENSE.GPL-3.0)
(the GNU GPL v3 it builds on). Third-party components and their licences are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Acknowledgements

This work has been supported by the [CRACY project](https://cra-cy.eu/), funded by the
European Union's Digital Europe Programme under grant agreement No 101190492.

Funded by the European Union. Views and opinions expressed are however those of the
author(s) only and do not necessarily reflect those of the European Union or the
European Health and Digital Executive Agency (HaDEA). Neither the European Union nor
the granting authority can be held responsible for them.
