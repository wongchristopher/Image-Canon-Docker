# image.canon Docker downloader

Back up photos and videos from your own image.canon account to a Linux server. This project uses the unofficial image.canon web API. It downloads originals by default and never deletes remote media. The project is MIT licensed and builds on Emma's [upstream downloader](https://github.com/0xEmma/Image-Canon-Docker).

## Authenticate on a workstation

Use a trusted, non-root Linux or macOS desktop with Python 3.10+ and Chromium sandbox support. The workstation runs interactive login. The headless server runs the browser-free sync image.

```sh
./scripts/login-host.sh
```

Sign in on the Canon page and complete any MFA or passkey prompts. The helper starts a fresh Chromium context and waits for the Canon web app to establish its session. The helper saves `config/auth.json` with mode `0600`. On supported Linux distributions install Chromium's OS prerequisites using Playwright's documented `install-deps chromium` command if required. If your workstation blocks Chromium sandboxing, use a supported workstation where the sandbox is available. Windows operators can use a supported Linux desktop or VM. Authenticator availability depends on the workstation. [Playwright browser documentation](https://playwright.dev/python/docs/browsers)

Transfer `auth.json` over SSH or SFTP with host-key verification and restrictive local permissions. Treat it as a password-equivalent secret. Use a private staging name on the server while transferring it. If the daemon is running, stop it before replacing `config/auth.json` atomically on the same filesystem, then start it again. This avoids a competing renewal during credential replacement. Use the same Canon account for a given download directory.

## Deploy on a Linux server

Run from the checkout on a local Linux filesystem. Choose a dedicated non-root numeric UID and GID for the service. The example uses `10001:10001`. If you choose another UID and GID, set `PUID` and `PGID` in `.env` and use those values for directory and credential ownership.

```sh
sudo install -d -m 0700 -o 10001 -g 10001 config downloads
# Copy the workstation credential to the server over SSH with a 077 umask.
# Run this on the server, with the staged credential in a private directory.
sudo install -m 0600 -o 10001 -g 10001 /path/to/staged/auth.json config/.auth-install
sudo mv -T config/.auth-install config/auth.json

docker compose up -d --build
docker compose logs -f sync
docker compose exec -T sync python -m image_canon status
```

Use real directories, including their parent paths. Put config and downloads on local filesystems with POSIX file locking and hard links. Give the names used in these instructions to the downloader only. For an existing installation, stop the previous daemon before transferring ownership. Back up `config`, `downloads`, and the manifest before upgrading. Restrict `auth.json` to mode `0600`. The version 1 credential format is readable. Its unscoped cookie dictionary is discarded during reuse. If renewal is rejected, run interactive login again.

The container drops all Linux capabilities, has a read-only root, and can write to the config and download mounts. It refreshes and atomically replaces `auth.json` in the config directory. The old host login alias `scripts/login.sh` now invokes workstation login. The X11 login service and credential environment export scripts have been removed. The CLI still imports legacy `AUTH_JSON` or `AUTH_JSON_B64` into the configured file when the file is missing. Compose uses the credential mount.

| Setting | Default | Purpose |
|---|---:|---|
| `SYNC_INTERVAL_SECONDS` | 3600 | Time between successful daemon passes. Failures back off and respect server retry timing. |
| `IMAGE_CANON_CONCURRENCY` | 4 | Up to 8 parallel downloads. |
| `IMAGE_CANON_PREVIEWS` | 0 | Set to 1 to download separately named previews when the original is pending or unavailable. |
| `HEALTH_MAX_AGE_SECONDS` | 7200 | Maximum age of the last successful full daemon pass. Increase this when scheduling longer intervals or large first synchronizations. |

A full pass updates the last-success timestamp if the listing finishes and all attempted transfers succeed. Pending originals remain visible even after a successful pass. `original_unavailable` covers explicit absence and HTTP 404/410, since the API evidence available to the downloader does not distinguish all retention expiry cases. HTTP 403 is reported as a failed transfer. When Canon rejects renewal, the daemon reports that interactive reauthentication is required and resumes by reading the replaced file on a later pass.

## Inspect and recover

```sh
docker compose run --rm sync sync --once --dry-run --max-items 5
docker compose run --rm sync sync --once
docker compose ps
```

Dry runs inspect listings and existing local state without writing the credential, downloads, staging files, manifest, or health file. Use a currently valid session for a dry run. Exit codes for a one-shot pass are 0 for a completed pass, 1 for an authentication failure, and 2 for a transfer, network, or synchronization failure. A limited pass leaves the last full-success timestamp intact. The status command reports the last full success, original count, pending and unavailable counts from the latest observed pass, transfer failures, authentication, and available bytes.

The manifest separates original and preview records. Old files stay at their existing paths. The first full writable pass migrates recognized original records and treats ambiguous legacy links as preview records. A newly retrieved original may get a suffix to preserve a pre-existing file. A corrupt manifest stops sync and remains on disk. If you cannot restore a known-good manifest, stop sync, rename the corrupt manifest for inspection, and start a new full pass. Existing files are never overwritten. Interrupted transfers can resume during a pass when a strong ETag and complete range metadata match. After a process crash the next pass clears its reserved staging files and verifies any completed files before reusing them.

See [SECURITY.md](SECURITY.md) for the threat model and [the controlled Canon live test](docs/live-test.md) for the compatibility check.

## Development

Use a virtual environment. Runtime, workstation login, tests, and audit tooling have separate hash-verified requirement files. Production and test images install only wheels from these locks.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-test.txt
.venv/bin/python -m pytest -q
docker build --target test -t image-canon-test .
docker run --rm --network none image-canon-test
```

The tests use loopback services and synthetic credentials. To update the locks with uv, regenerate them in order, review the dependency diff, and run CI's tests and vulnerability checks. The Dockerfile pins Alpine's signed security package revisions in addition to the Python base digest. If a pinned revision leaves the Alpine repository, update the affected pins together and rebuild and scan the image.

```sh
uv pip compile --universal --python-version 3.10 --generate-hashes pyproject.toml -o requirements.txt
uv pip compile --universal --python-version 3.10 --generate-hashes pyproject.toml --extra login -c requirements.txt -o requirements-login.txt
uv pip compile --universal --python-version 3.10 --generate-hashes pyproject.toml --extra test -c requirements.txt -o requirements-test.txt
uv pip compile --universal --python-version 3.12 --generate-hashes requirements-audit.in -o requirements-audit.txt
```
