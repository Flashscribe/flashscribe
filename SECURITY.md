# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability reporting ("Report a vulnerability" on the repository's Security tab), not in public issues. Include the version or commit, how to reproduce, and what an attacker gains.

We aim to acknowledge reports within three working days and to agree on a disclosure date with the reporter once a fix is ready.

## Supported versions

Until the first general-availability release (R1), fixes go to the default branch and the latest tagged release. From R1 on, the latest two minor versions receive security fixes, on release branches.

Release files and images are signed (cosign, keyless) and come with SBOMs; README.md ("Verifying a release") shows how to check them.

## Security model

[docs/security.md](docs/security.md) describes the trust boundaries, the mechanisms that enforce them, the testing behind them, and the weaknesses we already know about.
