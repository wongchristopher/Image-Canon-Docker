"""Commands for interactive login, synchronization and local health reporting."""

from __future__ import annotations

import argparse
import errno
import json
import logging
import os
import resource
import signal
import sys
import threading
import time
from dataclasses import asdict
from pathlib import Path

from .api import ApiError, ImageCanonClient
from .auth import AuthError, load_auth, needs_refresh
from .downloader import HEALTH_NAME, Downloader, DownloadError, load_manifest
from .filesystem import directory, read_file
from .network import NetworkError, RateLimited, Transport, retry_delay

log = logging.getLogger("image_canon")


def _default_auth_file():
    env = os.environ.get("AUTH_FILE") or os.environ.get("IMAGE_CANON_AUTH_FILE")
    if env:
        return Path(env).expanduser()
    local = Path.cwd() / "config" / "auth.json"
    if local.is_symlink() or local.exists():
        return local
    return Path.home() / ".config" / "image-canon-docker" / "auth.json"


def _event(event, *, level=logging.INFO, **fields):
    log.log(level, json.dumps({"event": event, **fields}, separators=(",", ":")))


def _attempt(args):
    downloader = None
    try:
        auth = load_auth(args.auth_file, migrate_env=not args.dry_run)
        api = ImageCanonClient(auth, mock_origin=args.test_mock_origin)
        downloader = Downloader(
            auth,
            api,
            args.download_dir,
            concurrency=args.concurrency,
            dry_run=args.dry_run,
            previews=args.previews,
        )
        result = downloader.sync_once(args.max_items)
        _event("sync_dry_run" if args.dry_run else "sync_pass", **asdict(result))
        return (2 if result.failed else 0), result.retry_after
    except AuthError:
        _event(
            "sync_failed",
            level=logging.ERROR,
            reason="interactive_reauthentication_required",
        )
        return 1, 0
    except RateLimited as exc:
        _event(
            "sync_failed",
            level=logging.WARNING,
            reason="rate_limited",
            retry_after=exc.delay,
        )
        return 2, exc.delay
    except (ApiError, DownloadError, NetworkError) as exc:
        # Exception text is excluded from the operational log, even when
        # debugging. A dependency or caller can supply unexpected messages.
        reason = {"ApiError": "api", "DownloadError": "sync_or_manifest"}.get(
            type(exc).__name__, "network"
        )
        _event("sync_failed", level=logging.ERROR, reason=reason)
        return 2, 0
    except OSError as exc:
        reason = (
            "disk_full" if exc.errno in (errno.ENOSPC, errno.EDQUOT) else "filesystem"
        )
        _event("sync_failed", level=logging.ERROR, reason=reason)
        return 2, 0
    except Exception:
        _event("sync_failed", level=logging.ERROR, reason="unexpected_error")
        return 2, 0
    finally:
        if downloader and not args.dry_run:
            _report_status(args, quiet=True)


def _daemon(args):
    stop = threading.Event()

    def handle_stop(_signum, _frame):
        stop.set()

    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)

    failures = 0
    while not stop.is_set():
        result, server_delay = _attempt(args)
        if result:
            failures += 1
            delay = max(retry_delay(failures), server_delay, 60 if result == 1 else 0)
        else:
            failures = 0
            delay = args.interval
        # Split potentially very long Retry-After into interruptible waits.
        deadline = time.monotonic() + min(delay, 10**12)
        while not stop.is_set() and time.monotonic() < deadline:
            stop.wait(min(60, max(0, deadline - time.monotonic())))
    return 0


def _report_status(args, *, quiet=False):
    local_auth = "credentials_present"
    try:
        if needs_refresh(load_auth(args.auth_file, migrate_env=False)):
            local_auth = "refresh_due"
    except AuthError:
        local_auth = "credentials_missing_or_invalid"
    payload = {
        "authentication": local_auth,
        "last_successful_sync": None,
        "success": False,
        "available_disk_bytes": None,
        "originals_total": None,
        "pending": None,
        "failed": None,
    }
    try:
        with directory(args.download_dir) as root:
            disk = os.fstatvfs(root)
            try:
                health = json.loads(read_file(root, HEALTH_NAME))
            except FileNotFoundError:
                health = {}
            if not isinstance(health, dict):
                raise ValueError
            manifest = load_manifest(root)
            counts = manifest.get("last_counts") or {}
            for key in (
                "pending",
                "unavailable",
                "failed",
                "checked_at",
                "retry_after",
            ):
                value = health.get(key, counts.get(key))
                if type(value) in (int, float):
                    payload[key] = value
            last = manifest.get("last_sync")
            if isinstance(last, str):
                from datetime import datetime

                payload["last_successful_sync"] = datetime.fromisoformat(
                    last
                ).isoformat()
            payload["available_disk_bytes"] = disk.f_bavail * disk.f_frsize
            payload["originals_total"] = len(manifest["originals"])
            if (
                local_auth != "credentials_missing_or_invalid"
                and health.get("authentication") == "reauthentication_required"
            ):
                payload["authentication"] = "reauthentication_required"
            if (
                local_auth == "credentials_present"
                and health.get("authentication") == "authenticated"
            ):
                payload["authentication"] = "authenticated"
            payload["success"] = health.get("success") is True
    except FileNotFoundError:
        pass
    except (OSError, DownloadError, ValueError, TypeError, AttributeError):
        payload["success"] = False
        payload["status_error"] = "local_state_unreadable"
    if quiet:
        _event("health", **payload)
    else:
        print(json.dumps(payload, separators=(",", ":")))
    if getattr(args, "healthcheck", False):
        age = time.time() - payload.get("checked_at", 0)
        return int(
            not (
                payload["success"]
                and 0 <= age < args.max_age
                and payload["authentication"]
                not in ("credentials_missing_or_invalid", "reauthentication_required")
                and (payload["available_disk_bytes"] or 0) > 0
            )
        )
    return int(
        "status_error" in payload or local_auth == "credentials_missing_or_invalid"
    )


def _positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def build_parser():
    parser = argparse.ArgumentParser(prog="image-canon-sync")
    parser.add_argument("--auth-file", type=Path, default=None)
    parser.add_argument("--download-dir", type=Path, default=None)
    parser.add_argument("--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("sync", "status", "login"):
        child = sub.add_parser(command)
        child.add_argument("--auth-file", type=Path, default=argparse.SUPPRESS)
        child.add_argument("--download-dir", type=Path, default=argparse.SUPPRESS)
        child.add_argument("--verbose", action="store_true", default=argparse.SUPPRESS)
        if command == "sync":
            child.add_argument("--once", action="store_true")
            child.add_argument("--dry-run", action="store_true")
            child.add_argument("--max-items", type=_positive)
            child.add_argument(
                "--interval",
                type=_positive,
                default=os.getenv("SYNC_INTERVAL_SECONDS", "3600"),
            )
            child.add_argument(
                "--concurrency",
                type=_positive,
                default=os.getenv("IMAGE_CANON_CONCURRENCY", "4"),
            )
            child.add_argument(
                "--previews",
                action="store_true",
                default=os.getenv("IMAGE_CANON_PREVIEWS") == "1",
            )
            child.add_argument("--test-mock-origin", help=argparse.SUPPRESS)
        elif command == "status":
            child.add_argument("--healthcheck", action="store_true")
            child.add_argument("--max-age", type=_positive, default=7200)
        else:
            child.add_argument("--timeout", type=_positive, default=300)
    return parser


def main(argv=None):
    if os.getenv("IMAGE_CANON_REQUIRE_NONROOT") == "1" and os.geteuid() == 0:
        print("The runtime requires a non-root user.", file=sys.stderr)
        return 1
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    for name in (
        "urllib3",
        "urllib3.connectionpool",
        "botocore",
        "botocore.auth",
        "botocore.endpoint",
        "boto3",
        "s3transfer",
        "playwright",
    ):
        logging.getLogger(name).setLevel(logging.CRITICAL + 1)
    if args.verbose:
        log.setLevel(logging.DEBUG)
    if args.auth_file is None:
        args.auth_file = _default_auth_file()
    if args.download_dir is None:
        args.download_dir = Path(
            os.getenv("DOWNLOAD_DIR")
            or os.getenv("IMAGE_CANON_DOWNLOAD_DIR")
            or "downloads"
        )
    if args.command == "login":
        from .login import main as login_main

        return login_main(
            ["--auth-file", str(args.auth_file), "--timeout", str(args.timeout)]
        )
    if args.command == "status":
        return _report_status(args)
    if args.test_mock_origin is not None:
        try:
            Transport(args.test_mock_origin)
        except NetworkError:
            parser.error("Mock configuration requires an explicit HTTP loopback port")
        if not args.once:
            parser.error("Mock configuration requires --once")
    if args.once or args.dry_run:
        return _attempt(args)[0]
    return _daemon(args)


if __name__ == "__main__":
    sys.exit(main())
