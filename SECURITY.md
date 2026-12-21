# Security policy

COLDSTEEL is an experimental concept. Do not use this release to protect production secrets. No version currently has a production security-support commitment, response-time guarantee or certification. The current concept baseline is the focus of maintenance; historical internal snapshots are not supported releases.

## Reporting

For sensitive reports, use GitHub's private vulnerability-reporting option in the official repository when it is enabled. If that option is unavailable, do not put sensitive details in public issues. No separate private contact is designated in this candidate. Never submit real keys, vaults, personal data or production plaintext.

Non-sensitive implementation defects and documentation corrections can be reported with a minimal synthetic reproducer, the source version/digest, generic platform/backend labels, expected behavior and actual behavior. Review logs before sharing them. Exact hardware inventories, local paths and account details are usually unnecessary.

## Interpretation of results

The published tests check specified behavior, backend interoperability and selected lifecycle failures. They do not establish a cryptanalytic margin, side-channel resistance or complete-system proof. A refusal test passing does not qualify an untested platform, filesystem or deployment. Consult the [release boundaries](docs/RELEASE-BOUNDARIES.md) and [recorded validation](docs/backend-validation.md).
