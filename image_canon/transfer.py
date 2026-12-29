"""Integrity checks, safe storage and retry logic for a single media object."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import secrets
import time
import zlib
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from urllib3.exceptions import HTTPError

from .filesystem import directory, regular_file
from .network import RETRYABLE, ConnectionFailed, RateLimited, retry_delay

CHUNK_SIZE = 64 * 1024
STAGE_PATTERN = re.compile(r"\.image-canon-[a-f0-9]{24}\.part")


class DownloadError(RuntimeError):
    pass


def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def positive_size(value):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise DownloadError("Invalid advertised file size")
    try:
        size = int(value)
    except ValueError:
        raise DownloadError("Invalid advertised file size") from None
    if size <= 0:
        raise DownloadError("Invalid advertised file size")
    return size


def matches_format(stream, extension):
    stream.seek(0)
    head = stream.read(384)
    if extension in {".jpg", ".jpeg"}:
        if len(head) < 6 or not head.startswith(b"\xff\xd8\xff"):
            return False
        stream.seek(-2, os.SEEK_END)
        return stream.read(2) == b"\xff\xd9"
    if extension == ".png":
        return head.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    if extension in {".cr2", ".tif", ".tiff"}:
        tiff = head.startswith((b"II*\x00", b"MM\x00*"))
        return tiff and (extension != ".cr2" or head[8:12] == b"CR\x02\x00")
    if extension == ".avi":
        return head.startswith(b"RIFF") and head[8:12] == b"AVI "
    if extension in {".mts", ".m2ts"}:
        return any(
            head[start : start + 1] == head[start + step : start + step + 1] == b"G"
            for start, step in ((0, 188), (4, 192))
        )
    if (
        extension == ".mov"
        and len(head) >= 8
        and head[4:8] in {b"moov", b"wide", b"mdat"}
    ):
        return True
    if len(head) < 16 or head[4:8] != b"ftyp":
        return False
    brand_end = min(int.from_bytes(head[:4], "big"), len(head))
    brands = {head[8:12], *(head[i : i + 4] for i in range(16, brand_end - 3, 4))}
    if extension in {".heic", ".heif", ".hif"}:
        return bool(brands & {b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1"})
    if extension == ".cr3":
        return b"crx " in brands
    return extension in {".mov", ".mp4", ".crm"}


@lru_cache(maxsize=2)
def _crc_table(polynomial):
    table = []
    for byte in range(256):
        for _ in range(8):
            byte = (byte >> 1) ^ (polynomial if byte & 1 else 0)
        table.append(byte)
    return table


class _CRC:
    def __init__(self, polynomial, width):
        self.width = width
        self.mask = (1 << (8 * width)) - 1
        self.value = self.mask
        self.table = _crc_table(polynomial)

    def update(self, chunk):
        value, table = self.value, self.table
        for byte in chunk:
            value = (value >> 8) ^ table[(value ^ byte) & 0xFF]
        self.value = value

    def digest(self):
        return (self.value ^ self.mask).to_bytes(self.width, "big")


class _CRC32:
    def __init__(self):
        self.value = 0

    def update(self, chunk):
        self.value = zlib.crc32(chunk, self.value)

    def digest(self):
        return self.value.to_bytes(4, "big")


def digest_file(stream, headers=None, listed_sha256=None):
    headers = headers or {}
    expected = []
    algorithms = {"sha256": hashlib.sha256()}
    for header, name, constructor in (
        ("Content-MD5", "md5", lambda: hashlib.md5(usedforsecurity=False)),
        ("x-amz-checksum-md5", "md5", lambda: hashlib.md5(usedforsecurity=False)),
        ("x-amz-checksum-sha1", "sha1", lambda: hashlib.sha1(usedforsecurity=False)),
        ("x-amz-checksum-sha256", "sha256", hashlib.sha256),
        ("x-amz-checksum-sha512", "sha512", hashlib.sha512),
        ("x-amz-checksum-crc32", "crc32", _CRC32),
        ("x-amz-checksum-crc32c", "crc32c", lambda: _CRC(0x82F63B78, 4)),
        ("x-amz-checksum-crc64nvme", "crc64nvme", lambda: _CRC(0x9A6C9329AC4BC9B5, 8)),
    ):
        if header not in headers:
            continue
        if (
            header.startswith("x-amz-")
            and headers.get("x-amz-checksum-type") == "COMPOSITE"
        ):
            continue
        if name not in algorithms:
            algorithms[name] = constructor()
        try:
            expected.append((name, base64.b64decode(headers[header], validate=True)))
        except (ValueError, binascii.Error):
            raise DownloadError("Invalid checksum header") from None
    stream.seek(0)
    while chunk := stream.read(CHUNK_SIZE):
        for algorithm in algorithms.values():
            algorithm.update(chunk)
    if any(algorithms[name].digest() != digest for name, digest in expected):
        raise DownloadError("Downloaded checksum mismatch")
    digest = algorithms["sha256"].hexdigest()
    if listed_sha256 is not None and (
        not isinstance(listed_sha256, str) or listed_sha256.lower() != digest
    ):
        raise DownloadError("Listing checksum mismatch")
    return digest


def _media_date(img):
    value = next(
        (
            img[name]
            for name in ("shootingTime", "shooting_time", "createdTime", "createTime")
            if img.get(name) is not None
        ),
        None,
    )
    if value is not None:
        try:
            return datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
        except ValueError:
            pass
        try:
            seconds = float(value)
            if seconds > 100_000_000_000:
                seconds /= 1000
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (TypeError, ValueError, OverflowError, OSError):
            pass
    return datetime.now(timezone.utc)


class MediaTransfer:
    def __init__(self, api, rate_delay, defer):
        self.api = api
        self._rate_delay = rate_delay
        self._defer = defer

    def _transfer(self, url, stream, expected_size):
        total = expected_size
        validator = None
        checksum_headers = {}
        deadline = time.monotonic() + 3600
        for attempt in range(4):
            delay = self._rate_delay()
            if delay:
                raise RateLimited(delay)
            pos = stream.tell()
            headers = {}
            if pos and validator:
                headers = {"Range": f"bytes={pos}-", "If-Match": validator}
            elif pos:
                stream.seek(0)
                stream.truncate()
                pos = 0
            try:
                with self.api.transport.request(
                    "GET",
                    url,
                    "storage",
                    headers=headers,
                    timeout=120,
                    buckets=self.api.storage_buckets(),
                ) as response:
                    status = response.status
                    if status in RETRYABLE:
                        delay = retry_delay(attempt, response.headers)
                        if status == 429 or delay > 30:
                            self._defer(delay)
                            raise RateLimited(delay)
                    elif status in (412, 416) and headers:
                        stream.seek(0)
                        stream.truncate()
                        validator = None
                        total = expected_size
                        delay = retry_delay(attempt)
                    elif status in (404, 410):
                        return None
                    else:
                        if status not in (200, 206):
                            raise DownloadError(f"Storage returned HTTP {status}")
                        response_headers = response.headers
                        if (
                            response_headers.get("Content-Encoding", "identity").lower()
                            != "identity"
                        ):
                            raise DownloadError("Unexpected storage content encoding")
                        length_header = response_headers.get("Content-Length")
                        length = (
                            positive_size(length_header)
                            if length_header is not None
                            else None
                        )
                        etag = response_headers.get("ETag", "")
                        if status == 206:
                            match = re.fullmatch(
                                r"bytes (\d+)-(\d+)/(\d+)",
                                response_headers.get("Content-Range", ""),
                            )
                            if (
                                not match
                                or not headers
                                or total is None
                                or etag != validator
                            ):
                                raise DownloadError("Unverifiable partial response")
                            start, end, size = map(int, match.groups())
                            if (
                                start != pos
                                or size != total
                                or end != size - 1
                                or length != size - pos
                            ):
                                raise DownloadError("Incorrect Content-Range")
                        else:
                            stream.seek(0)
                            stream.truncate()
                            if response_headers.get("Content-Range"):
                                raise DownloadError(
                                    "Unexpected Content-Range on full response"
                                )
                            if expected_size is not None and length not in (
                                None,
                                expected_size,
                            ):
                                raise DownloadError(
                                    "Advertised and received lengths differ"
                                )
                            total = length or expected_size
                            if (
                                total is None
                                and response_headers.get(
                                    "Transfer-Encoding", ""
                                ).lower()
                                != "chunked"
                            ):
                                raise DownloadError(
                                    "No verifiable response framing or file size"
                                )
                            validator = (
                                etag
                                if total and re.fullmatch(r'"[\x21\x23-\x7e]+"', etag)
                                else None
                            )
                            checksum_headers = response_headers
                        for chunk in response.stream(CHUNK_SIZE, decode_content=False):
                            if time.monotonic() > deadline:
                                raise DownloadError("Download deadline exceeded")
                            if total and stream.tell() + len(chunk) > total:
                                raise DownloadError("Download exceeded expected length")
                            stream.write(chunk)
                        size = stream.tell()
                        if size and (total is None or size == total):
                            return size, checksum_headers
                        delay = retry_delay(attempt)
            except (ConnectionFailed, HTTPError):
                delay = retry_delay(attempt)
            if attempt < 3:
                time.sleep(delay)
        raise DownloadError("Download failed after bounded retries")

    def store(self, root, item_id, img, url, extension, preview, expected_size):
        date = _media_date(img)
        folder = Path(f"{date.year:04d}/{date.month:02d}")
        stem = re.sub(r"[^A-Za-z0-9._-]+", "_", item_id).strip("._")[:100] or "item"
        if preview:
            stem += "-preview"
        stage = ".image-canon-" + secrets.token_hex(12) + ".part"
        with directory(folder, create=True, root=root) as dest_dir:
            handle = regular_file(
                root, stage, os.O_RDWR | os.O_CREAT | os.O_EXCL, private=True
            )
            try:
                with os.fdopen(handle, "w+b") as stream:
                    result = self._transfer(url, stream, expected_size)
                    if result is None:
                        return None
                    size, headers = result
                    if not matches_format(stream, extension):
                        raise DownloadError(
                            "Downloaded bytes do not match the media format"
                        )
                    digest = digest_file(
                        stream, headers, img.get("sha256") if not preview else None
                    )
                    stream.flush()
                    os.fsync(stream.fileno())
                    filename = self._publish(
                        root, stage, dest_dir, stem, extension, item_id, digest, size
                    )
                    info = os.stat(filename, dir_fd=dest_dir, follow_symlinks=False)
                    return {
                        "filename": str(folder / filename),
                        "size": size,
                        "sha256": digest,
                        "mtime_ns": info.st_mtime_ns,
                        "downloaded_at": utc_now(),
                    }
            finally:
                os.unlink(stage, dir_fd=root)

    @staticmethod
    def _publish(root, stage, dest, stem, extension, item_id, digest, size):
        identity = hashlib.sha256(item_id.encode()).hexdigest()[:20]
        for candidate in (
            stem,
            f"{stem}-{identity}",
            f"{stem}-{identity}-{secrets.token_hex(8)}",
        ):
            name = candidate + extension
            try:
                os.link(
                    stage, name, src_dir_fd=root, dst_dir_fd=dest, follow_symlinks=False
                )
            except FileExistsError:
                # Recover a completed download left after a crash before the
                # manifest update, via verified content identity.
                try:
                    with os.fdopen(regular_file(dest, name), "rb") as existing:
                        if (
                            os.fstat(existing.fileno()).st_size == size
                            and digest_file(existing) == digest
                        ):
                            return name
                except OSError:
                    pass
                continue
            os.fsync(dest)
            return name
        raise DownloadError("No unused filename could be allocated")
