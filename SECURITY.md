# Security

## Reporting

Use GitHub private vulnerability reporting on the maintained repository if available. Include the affected revision and synthetic reproduction details. Keep Canon session files, cookies, URLs, AWS tokens, account identifiers and media out of reports, logs and attachments.

## Threat model

The daemon treats listing fields, links, redirects, DNS answers and response bodies as untrusted. It limits Canon JSON traffic to the configured Canon production origin, STS traffic to the regional AWS endpoint, and media GETs to HTTPS S3 endpoints naming a bucket from Canon's bucket information. Each connection uses a checked public IP with TLS verification and SNI for the original hostname. Redirect responses stop the request. The transport ignores proxy, netrc, and cookie-jar environment behavior. The explicit one-shot test override can connect only to its configured IPv4 loopback origin and requires a synthetic AWS access key.

The Linux host, Docker administrators, the OS resolver configuration, and directories writable by the service owner are trusted. Limit write access to config and media to that dedicated UID. A process with that UID or administrator privileges can read local credentials or tamper with files. Use local storage and avoid exposing the download tree through a service that grants other users write access. Media remains untrusted after download. A signature check recognizes the expected container or media family. It does not validate every frame, image segment or codec.

Temporary credentials are stored as bearer-equivalent material. The app disables core dumps at its entry points and omits token values, cookies, URLs, response bodies, file names and account identifiers from operational output. Private directories, disk encryption, SSH host verification and restricted backups matter for data at rest. Legacy native CLI environment imports remain visible to the host process environment while set. Compose mounts credentials from disk.

## Workstation browser boundary

Interactive sign-in happens in a fresh, sandboxed Chromium context on the workstation. TLS errors fail normally. The app reads a session only when the top-level page is back on the exact HTTPS Canon app origin, then collects the app's session and the narrowly scoped renewal cookie if present. Canon's frontend owns OAuth requests and state handling. This project does not consume raw callback query tokens; independent verification of Canon's state handling requires access to its documented or observable protocol. Browser navigation and standard password/MFA/passkey prompts are controlled by Canon and Chromium. The workstation browser may contact additional first-party or identity provider origins needed by the sign-in flow. The daemon's DNS pinning and destination allowlist do not cover the workstation browser. Run login on a trusted workstation and verify account prompts and browser destinations. Chromium isolation depends on platform sandbox support and OS policy. [Playwright browser launch options](https://playwright.dev/python/docs/api/class-browsertype#browser-type-launch-option-chromium-sandbox)

## Remaining operational risks

- Canon can change its undocumented login, cookie or refresh contract, bucket hosts, listing fields or retention behavior. MFA, passkeys, live renewal and regional storage routing need the [controlled live test](docs/live-test.md) before production rollout.
- Media is accepted only on recognized S3 endpoint families. Deployments using other hostnames or redirects fail closed until the destination is independently verified and support is reviewed.
- A strong ETag and matching range metadata protect an in-process resume. An interrupted process restarts the transfer. Supported full-object checksum headers are verified when available; S3 composite hashes and unsupported checksum algorithms cannot establish integrity here. A stored SHA-256 detects later changes when a file's modification time changes. Independent storage scrubbing is needed to detect latent corruption that leaves metadata unchanged.
- A large, rate-limited or slow first pass can exceed the health freshness threshold. Docker health status reports the condition and Compose does not restart a container solely because it is unhealthy. Authenticate again when indicated and investigate disk exhaustion or repeated transfer errors.
- Hashed wheels, image digests and Action SHAs make inputs reviewable. The browser executable is the revision selected by the locked Playwright package and fetched by Playwright's installer. Watch browser and dependency advisories, and update the locks and base image regularly.
