"""Synchronize original media and optionally retain separately named previews."""

from __future__ import annotations

import errno
import json
import logging
import math
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .auth import AuthError
from .filesystem import atomic_write, directory, file_lock, read_file, regular_file
from .network import RateLimited
from .transfer import (
    STAGE_PATTERN,
    DownloadError,
    MediaTransfer,
    digest_file,
    matches_format,
    positive_size,
    utc_now,
)

log = logging.getLogger(__name__)
MANIFEST_NAME = "manifest.json"
HEALTH_NAME = ".health.json"
MAX_PAGES = 10000
_EXTENSIONS = {
    ".jpg",
    ".jpeg",
    ".png",
    ".heic",
    ".heif",
    ".cr2",
    ".cr3",
    ".hif",
    ".tif",
    ".tiff",
    ".mov",
    ".mp4",
    ".crm",
    ".mts",
    ".m2ts",
    ".avi",
}
_ORIGINAL_SOURCES = {"original", "expand_original"}


@dataclass
class SyncSummary:
    listed: int = 0
    downloaded: int = 0
    originals: int = 0
    previews: int = 0
    pending: int = 0
    unavailable: int = 0
    skipped: int = 0
    failed: int = 0
    would_download: int = 0
    retry_after: float = 0


def load_manifest(root):
    try:
        data = json.loads(read_file(root, MANIFEST_NAME, limit=256 * 1024 * 1024))
    except FileNotFoundError:
        return {"version": 2, "last_sync": None, "originals": {}, "previews": {}}
    except (OSError, ValueError, RecursionError):
        raise DownloadError(
            "Manifest unreadable. Preserve it and inspect before resuming"
        ) from None
    if not isinstance(data, dict):
        raise DownloadError("Invalid manifest structure")
    if data.get("version") == 1 and isinstance(data.get("files"), dict):
        originals, previews = {}, {}
        for content_id, entry in data["files"].items():
            if not isinstance(entry, dict):
                raise DownloadError("Invalid legacy manifest entry")
            target = originals if entry.get("source") in _ORIGINAL_SOURCES else previews
            target[content_id] = entry
        # Older last_sync values also included failed passes.
        return {
            "version": 2,
            "last_sync": None,
            "originals": originals,
            "previews": previews,
        }
    if data.get("version") != 2 or any(
        not isinstance(data.get(key), dict)
        or any(not isinstance(entry, dict) for entry in data[key].values())
        for key in ("originals", "previews")
    ):
        raise DownloadError("Invalid manifest structure")
    return data


def _extension(img, url, preview):
    suffix = Path(urlsplit(url).path).suffix.lower()
    if preview:
        return suffix if suffix in _EXTENSIONS else ".jpg"
    hint = "." + str(img.get("extName") or img.get("format") or "").lower().lstrip(".")
    if hint in _EXTENSIONS:
        return hint
    return suffix if suffix in _EXTENSIONS else None


class Downloader:
    def __init__(
        self, auth, api, download_dir, concurrency=4, dry_run=False, previews=False
    ):
        self.auth = auth
        self.api = api
        self.download_dir = Path(download_dir)
        self.concurrency = max(1, min(concurrency, 8))
        self.dry_run = dry_run
        self.previews = previews
        self._guard = threading.Lock()
        self._blocked_until = 0.0
        self._media = MediaTransfer(api, self._rate_delay, self._defer)
        self.last_summary = SyncSummary()
        self.authenticated = False

    def _rate_delay(self):
        with self._guard:
            return max(0, self._blocked_until - time.monotonic())

    def _defer(self, delay):
        with self._guard:
            self._blocked_until = max(self._blocked_until, time.monotonic() + delay)

    def _is_done(self, root, entry, expected_size):
        if not entry:
            return False
        filename = entry.get("filename")
        if not isinstance(filename, str):
            return False
        path = Path(filename)
        if path.is_absolute() or ".." in path.parts or len(path.parts) != 3:
            return False
        try:
            with directory(path.parent, root=root) as parent:
                with os.fdopen(regular_file(parent, path.name), "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if info.st_size != entry.get("size") or expected_size not in (
                        None,
                        info.st_size,
                    ):
                        return False
                    if not matches_format(stream, path.suffix):
                        return False
                    if entry.get("sha256") and info.st_mtime_ns != entry.get(
                        "mtime_ns"
                    ):
                        return digest_file(stream) == entry["sha256"]
                    return True
        except OSError:
            return False

    def _process(self, root, manifest, item_id, img):
        result = SyncSummary()
        try:
            self._process_media(root, manifest, item_id, img, result)
        except RateLimited as exc:
            result.failed += 1
            result.retry_after = exc.delay
            log.warning("event=download_failed reason=rate_limited")
        except OSError as exc:
            result.failed += 1
            reason = (
                "disk_full"
                if exc.errno in (errno.ENOSPC, errno.EDQUOT)
                else "filesystem"
            )
            log.warning("event=download_failed reason=%s", reason)
        except Exception:
            result.failed += 1
            log.warning("event=download_failed reason=invalid_or_unavailable_transfer")
        return result

    def _process_media(self, root, manifest, item_id, img, result):
        links = img.get("links") or {}
        original_exists = img.get("originalExists")
        expected = img.get("contentLength", img.get("size"))
        expected_size = (
            positive_size(expected)
            if expected is not None and original_exists not in (False, 0)
            else None
        )
        if self._is_done(root, manifest["originals"].get(item_id), expected_size):
            result.skipped += 1
            return

        result.pending = 1
        original = (
            links.get("original")
            if original_exists is not False and original_exists != 0
            else None
        )
        if original and original == links.get("largeThumbnail"):
            original = None
        if not original and original_exists not in (False, 0) and not links:
            zone = self.api._download_zone(img)
            if zone in _ORIGINAL_SOURCES:
                original, _ = self.api.get_download_url(img, source=zone)
        unavailable = original_exists in (False, 0)
        if original:
            if self._retrieve(
                root,
                manifest["originals"],
                item_id,
                img,
                original,
                False,
                expected_size,
            ):
                if self.dry_run:
                    result.would_download += 1
                else:
                    result.pending = 0
                    result.originals += 1
                    result.downloaded += 1
                return
            unavailable = True
        if unavailable:
            result.unavailable += 1
            log.info("event=original_unavailable")

        if not self.previews:
            return
        if self._is_done(root, manifest["previews"].get(item_id), None):
            result.skipped += 1
            return
        preview = links.get("download") if original_exists in (False, 0) else None
        preview = preview or links.get("largeThumbnail")
        if not preview and not links:
            preview, _ = self.api.get_download_url(img, source="extra_large")
        if preview and self._retrieve(
            root, manifest["previews"], item_id, img, preview, True, None
        ):
            if self.dry_run:
                result.would_download += 1
            else:
                result.previews += 1
                result.downloaded += 1
        elif preview:
            result.failed += 1

    def _retrieve(self, root, entries, item_id, img, url, preview, expected):
        self.api.transport.validate(url, "storage", self.api.storage_buckets())
        extension = _extension(img, url, preview)
        if not extension:
            raise DownloadError("Unsupported media extension")
        if self.dry_run:
            return True
        entry = self._media.store(root, item_id, img, url, extension, preview, expected)
        if entry is None:
            return False
        with self._guard:
            entries[item_id] = entry
        return True

    def _list(self, cursor, can_refresh):
        token = self.auth.user["idToken"]
        generation = self.auth.generation
        try:
            return self.api.get_file_list(cursor=cursor)
        except AuthError:
            if not can_refresh:
                raise
            self.api.ensure_fresh(rejected_token=token, rejected_generation=generation)
            return self.api.get_file_list(cursor=cursor)

    def _sync_locked(self, root, max_items):
        summary = self.last_summary
        manifest = (
            load_manifest(root)
            if root is not None
            else {
                "version": 2,
                "originals": {},
                "previews": {},
            }
        )
        if not self.dry_run:
            for name in os.listdir(root):
                if STAGE_PATTERN.fullmatch(name):
                    os.unlink(name, dir_fd=root)
        self.authenticated = False
        if not self.dry_run:
            self.api.ensure_fresh()
        cursor = None
        cursors = set()
        seen = set()
        with ThreadPoolExecutor(max_workers=self.concurrency) as pool:
            for _ in range(MAX_PAGES):
                if self._rate_delay():
                    raise RateLimited(self._rate_delay())
                items, next_cursor = self._list(cursor, can_refresh=not self.dry_run)
                self.authenticated = True
                if next_cursor is not None:
                    key = json.dumps(next_cursor, sort_keys=True, separators=(",", ":"))
                    if key in cursors:
                        raise DownloadError("Listing repeated a pagination cursor")
                    cursors.add(key)
                remaining = (
                    max_items - summary.listed if max_items is not None else len(items)
                )
                batch = []
                for item in items[:remaining]:
                    summary.listed += 1
                    img = (
                        (item.get("imgInfo") or item)
                        if isinstance(item, dict)
                        else None
                    )
                    if not isinstance(img, dict):
                        summary.failed += 1
                        continue
                    item_id = next(
                        (
                            str(metadata[key]).strip()
                            for metadata, keys in (
                                (img, ("contentId", "id", "imageId", "s3KeyId")),
                                (item, ("contentId", "imageId")),
                            )
                            for key in keys
                            if isinstance(metadata.get(key), (str, int))
                            and str(metadata[key]).strip()
                        ),
                        "",
                    )
                    if not item_id:
                        summary.failed += 1
                    elif item_id not in seen:
                        seen.add(item_id)
                        batch.append(
                            pool.submit(self._process, root, manifest, item_id, img)
                        )
                    else:
                        summary.skipped += 1
                for future in batch:
                    result = asdict(future.result())
                    summary.retry_after = max(
                        summary.retry_after, result.pop("retry_after")
                    )
                    for key, value in result.items():
                        setattr(summary, key, getattr(summary, key) + value)
                if not self.dry_run and any(
                    future.result().downloaded for future in batch
                ):
                    atomic_write(root, MANIFEST_NAME, json.dumps(manifest).encode())
                cursor = next_cursor
                if (
                    summary.retry_after
                    or cursor is None
                    or max_items is not None
                    and summary.listed >= max_items
                ):
                    break
            else:
                raise DownloadError("Listing exceeded pagination safety limit")
        if not self.dry_run and not summary.failed and max_items is None:
            manifest["last_sync"] = utc_now()
            manifest["last_counts"] = {
                "pending": summary.pending,
                "unavailable": summary.unavailable,
            }
            atomic_write(root, MANIFEST_NAME, json.dumps(manifest).encode())
        return summary

    def _write_health(self, root, success, auth_status):
        disk = os.fstatvfs(root)
        manifest = load_manifest(root)
        payload = {
            "last_successful_sync": manifest.get("last_sync"),
            "checked_at": int(time.time()),
            "success": success,
            "authentication": auth_status,
            "available_disk_bytes": disk.f_bavail * disk.f_frsize,
            "originals_total": len(manifest["originals"]),
            **asdict(self.last_summary),
        }
        if self.last_summary.retry_after:
            payload["retry_not_before"] = math.ceil(
                time.time() + self.last_summary.retry_after
            )
        atomic_write(root, HEALTH_NAME, json.dumps(payload).encode())

    def _run_locked(self, root, max_items):
        success = False
        auth_status = "unknown"
        try:
            health = json.loads(read_file(root, HEALTH_NAME))
            until = health.get("retry_not_before") if isinstance(health, dict) else None
        except (ValueError, OSError):
            until = None
        now = time.time()
        if type(until) is int and now < until:
            self.last_summary.retry_after = until - now
            self.last_summary.failed = 1
            return self.last_summary
        try:
            try:
                result = self._sync_locked(root, max_items)
            except RateLimited as exc:
                self.last_summary.failed += 1
                self.last_summary.retry_after = exc.delay
                self._defer(exc.delay)
                result = self.last_summary
            success = not result.failed and max_items is None
            return result
        except AuthError:
            self.authenticated = False
            auth_status = "reauthentication_required"
            self.last_summary.failed += 1
            raise
        except Exception:
            self.last_summary.failed += 1
            raise
        finally:
            if self.authenticated:
                auth_status = "authenticated"
            try:
                self._write_health(root, success, auth_status)
            except (OSError, DownloadError):
                log.warning("event=health_write_failed")

    def sync_once(self, max_items=None):
        self.last_summary = SyncSummary()
        if self.dry_run:
            try:
                with directory(self.download_dir) as root:
                    return self._sync_locked(root, max_items)
            except FileNotFoundError:
                return self._sync_locked(None, max_items)
        try:
            with directory(self.download_dir, create=True) as root:
                with file_lock(root, ".sync.lock"):
                    return self._run_locked(root, max_items)
        except BlockingIOError:
            raise DownloadError(
                "Another synchronization holds the download directory lock"
            ) from None
