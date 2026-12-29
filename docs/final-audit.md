# Final security and reliability audit

Reviewed against upstream `cc61be5`. See the [initial audit](initial-audit.md) for the baseline findings and the [controlled live test](live-test.md) for the deployment acceptance check.

## Resolved and regression-tested

| Baseline risk | Verified change and evidence |
|---|---|
| Credential leakage into log output and errors | Sanitized API and STS error paths, structured sync and health output, private credential creation, and tests that put a synthetic secret in rejected responses and verify exception and log output. [Transport and credential tests](../tests/test_security.py) |
| Unscoped authentication cookies and callback tokens | The workstation exports the Canon app session and selectively persists a refresh-scoped cookie with metadata. Cookie isolation and a foreign callback are covered. Browser-controlled OAuth remains a separate boundary below. [Workstation tests](../tests/test_login.py), [cookie tests](../tests/test_security.py) |
| Redirect replay, untrusted storage destinations, and SSRF | Purpose-scoped HTTPS origins, S3 bucket matching, public address validation with IP pinning and named TLS identity, and redirect refusal. The test-only HTTP origin is explicit and restricted to loopback. [Destination and redirect tests](../tests/test_security.py) |
| Unsafe credentials, partials, paths and publication | Descriptor-relative opens, restrictive credentials, locked state, format and size checks, available full-object checksums, guarded ranges, and atomic non-clobber publication. Symlinks, collisions, corrupted data, interrupted transfers and disk exhaustion are covered. [Filesystem and HTTP tests](../tests/test_security.py), [transfer tests](../tests/test_reliability.py), [checksum tests](../tests/test_media_checks.py) |
| Preview could satisfy an original backup | Original-only default, an explicit preview setting, separate records, and regression tests covering legacy manifest migration and preview upgrades. [Sync tests](../tests/test_sync.py), [upgrade tests](../tests/test_reliability.py) |
| Sync failures could appear successful or loop indefinitely | Whole-pass success timestamps, locks, coordinated refresh, bounded pagination and backoff, persisted rate deferral, dry-run isolation, and health reporting. [Refresh tests](../tests/test_security.py), [reliability tests](../tests/test_reliability.py) |
| Mutable build inputs and broad runtime permissions | Hash-locked wheels, digest-pinned base and scanner, commit-pinned Actions, a non-root read-only Compose service with limited resources, and scheduled security scanning. [Dockerfile](../Dockerfile), [Compose checks](../tests/check_container.py), [CI](../.github/workflows/ci.yml) |

## Verification

- 79 loopback-only tests passed on Python 3.10 and in the Linux Python 3.12 test image. The test image ran with networking disabled. Both production runtime smoke tests passed with a read-only root, dropped capabilities and synthetic credentials.
- Ruff, Bandit, Actionlint, ShellCheck, Python byte-compilation, Compose security assertions and `git diff --check` passed. The amd64 base from the pinned multi-architecture index built and started under local emulation.
- pip-audit reported no known vulnerabilities for the final runtime, login, test and audit locks. The audit-tool lock was updated to a patched `filelock` after the initial scanner reported advisories.
- Trivy initially reported 53 high-severity findings for the Debian slim candidate. The selected Alpine base received pinned BusyBox, SQLite, and Kerberos updates. Removing build-only pip addressed its remaining runtime advisories. Trivy reported zero findings across all severities for the patched arm64 and amd64 runtime scans and zero Dockerfile misconfigurations.

## Outstanding risks and production acceptance

- Live Canon authentication, MFA and passkeys, renewal cookies, presign zone routing, and representative original formats remain to be validated with an account owner's approval. Automated verification used synthetic account data only.
- Canon's browser app owns the OAuth exchange and state. Independent state verification and strict egress allowlisting for all workstation browser traffic remain outside the daemon's tested network boundary. Workstation sandbox availability and authorized third-party sign-in destinations depend on the host and Canon account flow.
- A content signature checks the file family. Missing checksums, unsupported full-object algorithms and multipart composite checksums limit end-to-end verification. Stored digests are checked on observed local changes. Keep independent copies and use storage scrubbing to detect latent disk corruption.
- New or changed Canon download endpoints will fail closed until verified. Explicit absence and storage HTTP 404/410 are reported as unavailable. Canon expiry can be indistinguishable from other causes of absence.
- Trivy and pip-audit reflect their advisory feeds at scan time. Monitor scheduled results and rebuild on base and package updates. [Threat model and operating boundaries](../SECURITY.md)
