import base64
import errno
import hashlib
import json
import os

import pytest
from mock_server import FILE_BYTES
from test_sync import _auth

from image_canon import downloader, network
from image_canon.api import ImageCanonClient
from image_canon.downloader import MANIFEST_NAME, Downloader, DownloadError
from image_canon.filesystem import directory, file_lock
from image_canon.transfer import CHUNK_SIZE


def _new(server, tmp_path, **options):
    auth = _auth(tmp_path / "auth.json")
    api = ImageCanonClient(auth, mock_origin=server.base_url)
    return Downloader(auth, api, tmp_path / "downloads", concurrency=1, **options)


def _response(handler, status, payload, **headers):
    handler.send_response(status)
    handler.send_header("Content-Length", str(len(payload)))
    for key, value in headers.items():
        handler.send_header(key.replace("_", "-"), value)
    handler.end_headers()
    handler.wfile.write(payload)


def test_preview_upgrades_without_replacing_preview(server, tmp_path):
    client = _new(server, tmp_path, previews=True)
    first = client.sync_once()
    assert first.originals == 3 and first.previews == first.pending == 1
    preview = client.download_dir / "2026/12/img-002-preview.jpg"
    previous = preview.read_bytes()
    item = server.items[1]["imgInfo"]
    payload = b"\x00\x00\x00\x14ftypcrx \x00\x00\x00\x00crx "
    item.update(originalExists=True, contentLength=len(payload))
    item["links"]["original"] = server.base_url + "/files/new.cr3"
    server.overrides["/files/new.cr3"] = lambda handler: _response(
        handler, 200, payload
    )
    second = client.sync_once()
    assert second.originals == 1 and second.previews == second.pending == 0
    assert preview.read_bytes() == previous
    assert (client.download_dir / "2026/12/img-002.cr3").read_bytes() == payload


@pytest.mark.parametrize("bad_range", [False, True])
def test_interrupted_transfer_validates_full_range(
    server, tmp_path, monkeypatch, bad_range
):
    monkeypatch.setattr(downloader.time, "sleep", lambda _: None)
    item = server.items[0]["imgInfo"]
    payload = b"\xff\xd8\xff\xe0" + b"a" * (2 * CHUNK_SIZE) + b"\xff\xd9"
    item["contentLength"] = len(payload)
    calls = []

    def partial(handler):
        calls.append(handler.headers.get("Range"))
        if calls[-1] is None:
            handler.send_response(200)
            handler.send_header("Content-Length", str(len(payload)))
            handler.send_header("ETag", '"version-one"')
            handler.end_headers()
            handler.wfile.write(payload[:CHUNK_SIZE])
        else:
            assert handler.headers["If-Match"] == '"version-one"'
            pos = CHUNK_SIZE
            advertised_begin = pos + int(bad_range)
            _response(
                handler,
                206,
                payload[pos:],
                Content_Range=f"bytes {advertised_begin}-{len(payload) - 1}/{len(payload)}",
                ETag='"version-one"',
            )

    server.overrides["/files/img-001.jpg"] = partial
    client = _new(server, tmp_path)
    result = client.sync_once(1)
    assert result.failed == int(bad_range)
    assert calls == [None, f"bytes={CHUNK_SIZE}-"]
    final = client.download_dir / "2026/12/img-001.jpg"
    if bad_range:
        assert not final.exists()
    else:
        assert final.read_bytes() == payload
    assert not list(client.download_dir.rglob("*.part"))


def test_changed_version_is_restarted_and_not_appended(server, tmp_path, monkeypatch):
    monkeypatch.setattr(downloader.time, "sleep", lambda _: None)
    payload = b"\xff\xd8\xff\xe0" + b"b" * (2 * CHUNK_SIZE) + b"\xff\xd9"
    server.items[0]["imgInfo"]["contentLength"] = len(payload)
    calls = []

    def changed(handler):
        calls.append(handler.headers.get("Range"))
        if len(calls) == 1:
            handler.send_response(200)
            handler.send_header("Content-Length", str(len(payload)))
            handler.send_header("ETag", '"old"')
            handler.end_headers()
            handler.wfile.write(b"a" * CHUNK_SIZE)
        elif len(calls) == 2:
            assert handler.headers["If-Match"] == '"old"'
            _response(handler, 412, b"")
        else:
            _response(handler, 200, payload, ETag='"new"')

    server.overrides["/files/img-001.jpg"] = changed
    client = _new(server, tmp_path)
    assert client.sync_once(1).originals == 1
    assert calls == [None, f"bytes={CHUNK_SIZE}-", None]
    assert (client.download_dir / "2026/12/img-001.jpg").read_bytes() == payload


@pytest.mark.parametrize("issue", ["checksum", "size", "format", "unsolicited_range"])
def test_corrupt_transfers_are_not_published(server, tmp_path, issue):
    payload = FILE_BYTES["img-001.jpg"]
    headers = {}
    status = 200
    if issue == "checksum":
        headers["x_amz_checksum_sha256"] = base64.b64encode(
            hashlib.sha256(b"wrong").digest()
        ).decode()
    elif issue == "size":
        payload += b"extra"
    elif issue == "format":
        payload = b"x" * len(payload)
    else:
        status = 206
        headers["Content_Range"] = f"bytes 0-{len(payload) - 1}/{len(payload)}"
    server.overrides["/files/img-001.jpg"] = lambda handler: _response(
        handler, status, payload, **headers
    )
    client = _new(server, tmp_path)
    assert client.sync_once().failed == 1
    assert not (client.download_dir / "2026/12/img-001.jpg").exists()
    data = json.loads((client.download_dir / MANIFEST_NAME).read_text())
    assert data["last_sync"] is None


def test_path_traversal_and_symlink_collisions(server, tmp_path):
    client = _new(server, tmp_path)
    client.download_dir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    target = outside / "sentinel"
    target.write_text("untouched")
    folder = client.download_dir / "2026/12"
    folder.mkdir(parents=True)
    (folder / "escape.jpg").symlink_to(target)
    server.items[0]["imgInfo"]["contentId"] = "../../../escape"
    assert client.sync_once(1).originals == 1
    assert target.read_text() == "untouched"
    assert (folder / "escape.jpg").is_symlink()
    assert len(list(folder.glob("escape-*.jpg"))) == 1


def test_symlinked_download_directory_and_manifest_are_rejected(server, tmp_path):
    client = _new(server, tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    client.download_dir.symlink_to(outside, target_is_directory=True)
    with pytest.raises(OSError):
        client.sync_once()
    assert not list(outside.iterdir())
    client.download_dir.unlink()
    client.download_dir.mkdir()
    (client.download_dir / "2026").symlink_to(outside, target_is_directory=True)
    assert client.sync_once(1).failed == 1
    assert not list(outside.iterdir())
    original = outside / "manifest.json"
    original.write_text("{}")
    (client.download_dir / MANIFEST_NAME).symlink_to(original)
    with pytest.raises(DownloadError):
        client.sync_once()
    assert original.read_text() == "{}"


def test_filename_collisions_preserve_unrelated_media(server, tmp_path):
    client = _new(server, tmp_path)
    server.items[0]["imgInfo"]["contentId"] = "same/name"
    server.items[3]["imageId"] = "same name"
    client.sync_once()
    downloaded = list((client.download_dir / "2026/12").glob("same_name*.jpg"))
    assert len(downloaded) == 2
    assert {path.read_bytes() for path in downloaded} == {
        FILE_BYTES["img-001.jpg"],
        FILE_BYTES["img-004.jpg"],
    }


def test_corrupt_manifest_preserved_and_dry_run_does_not_write(server, tmp_path):
    client = _new(server, tmp_path, dry_run=True)
    client.download_dir.mkdir()
    path = client.download_dir / MANIFEST_NAME
    path.write_bytes(b"broken.json")
    with pytest.raises(DownloadError):
        client.sync_once()
    assert list(client.download_dir.iterdir()) == [path]
    assert path.read_bytes() == b"broken.json"


def test_concurrent_pass_lock_and_recovery(server, tmp_path):
    client = _new(server, tmp_path)
    client.download_dir.mkdir()
    stage = client.download_dir / (".image-canon-" + "a" * 24 + ".part")
    stage.write_bytes(b"stale")
    with directory(client.download_dir) as root, file_lock(root, ".sync.lock"):
        with pytest.raises(DownloadError, match="Another synchronization"):
            client.sync_once()
    assert stage.exists()
    assert client.sync_once().originals == 3
    assert not stage.exists()


def test_repeated_cursor_marks_pass_failed(server, tmp_path):
    def repeats(handler):
        handler._send_json(200, {"Items": [], "LastEvaluatedKey": {"offset": 0}})

    server.overrides["/getFileList"] = repeats
    client = _new(server, tmp_path)
    with pytest.raises(DownloadError, match="repeated"):
        client.sync_once()
    health = json.loads((client.download_dir / downloader.HEALTH_NAME).read_text())
    assert health["success"] is False
    assert health["failed"] == 1 and health["last_successful_sync"] is None


def test_download_rate_limit_respects_retry_after(server, tmp_path):
    def rate_limit(handler):
        _response(handler, 429, b"", Retry_After="90")

    server.overrides["/files/img-001.jpg"] = rate_limit
    client = _new(server, tmp_path)
    result = client.sync_once()
    assert result.failed and result.retry_after == 90
    assert len([r for r in server.requests if r["path"].startswith("/files/")]) == 1


def test_api_rate_limit_backs_off_with_jitter(server, tmp_path, monkeypatch):
    sleeps = []
    monkeypatch.setattr(network.time, "sleep", sleeps.append)

    def rate_limit(handler):
        _response(handler, 429, b"", Retry_After="5")

    server.overrides["/getBucketInfo"] = rate_limit
    client = _new(server, tmp_path)
    result = client.sync_once()
    assert result.failed == 1 and 5 <= result.retry_after <= 8
    assert sleeps == [5, 5, 5]


def test_disk_full_is_reported_and_partial_not_published(
    server, tmp_path, monkeypatch, caplog
):
    client = _new(server, tmp_path)
    original_fsync = os.fsync

    def full(fd):
        if os.fstat(fd).st_size == len(FILE_BYTES["img-001.jpg"]):
            raise OSError(errno.ENOSPC, "no space")
        original_fsync(fd)

    monkeypatch.setattr(os, "fsync", full)
    assert client.sync_once(1).failed == 1
    assert "disk_full" in caplog.text
    assert not (client.download_dir / "2026/12/img-001.jpg").exists()
    assert not list(client.download_dir.rglob("*.part"))


def test_legacy_preview_is_migrated_and_does_not_hide_original(server, tmp_path):
    client = _new(server, tmp_path)
    folder = client.download_dir / "2026/12"
    folder.mkdir(parents=True)
    existing = folder / "img-001.jpg"
    existing.write_bytes(FILE_BYTES["img-001-preview.jpg"])
    manifest = client.download_dir / MANIFEST_NAME
    manifest.write_text(
        json.dumps(
            {
                "version": 1,
                "last_sync": "2026-12-01T10:00:00+00:00",
                "files": {
                    "img-001": {
                        "filename": "2026/12/img-001.jpg",
                        "size": existing.stat().st_size,
                        "source": "download",
                    }
                },
            }
        )
    )
    result = client.sync_once(1)
    assert result.originals == 1
    data = json.loads(manifest.read_text())
    assert data["last_sync"] is None
    assert data["previews"]["img-001"]["filename"] == "2026/12/img-001.jpg"
    original = client.download_dir / data["originals"]["img-001"]["filename"]
    assert original.read_bytes() == FILE_BYTES["img-001.jpg"]
    assert existing.read_bytes() == FILE_BYTES["img-001-preview.jpg"]


def test_dry_run_on_existing_directory_is_read_only(server, tmp_path):
    client = _new(server, tmp_path)
    client.sync_once()
    before = {
        path: path.read_bytes()
        for path in client.download_dir.rglob("*")
        if path.is_file()
    }
    client.dry_run = True
    client.sync_once()
    assert before == {
        path: path.read_bytes()
        for path in client.download_dir.rglob("*")
        if path.is_file()
    }


def test_reauth_on_mid_pass_reuses_pagination_cursor(server, tmp_path):
    client = _new(server, tmp_path)
    cursors = []

    def listing(handler):
        cursor = server.requests[-1]["body"].get("LastEvaluatedKey")
        cursors.append(cursor)
        if len(cursors) == 1:
            handler._send_json(
                200, {"Items": server.items[:2], "LastEvaluatedKey": {"offset": 2}}
            )
        elif len(cursors) == 2:
            handler._send_json(423, {"message": "expired"})
        else:
            handler._send_json(200, {"Items": server.items[2:]})

    server.overrides["/getFileList"] = listing
    result = client.sync_once()
    assert result.failed == 0 and result.originals == 3
    assert cursors == [None, {"offset": 2}, {"offset": 2}]
    assert server.refresh_count == 1


def test_expired_session_that_cannot_refresh_is_unhealthy(server, tmp_path):
    from image_canon.auth import AuthError

    client = _new(server, tmp_path)
    server.overrides["/getBucketInfo"] = lambda handler: handler._send_json(423, {})
    server.overrides["/refreshTokenWeb"] = lambda handler: handler._send_json(401, {})
    with pytest.raises(AuthError):
        client.sync_once()
    health = json.loads((client.download_dir / downloader.HEALTH_NAME).read_text())
    assert health["authentication"] == "reauthentication_required"
    assert health["success"] is False


def test_retry_after_is_preserved_across_new_instances(server, tmp_path):
    server.overrides["/files/img-001.jpg"] = lambda handler: _response(
        handler,
        429,
        b"",
        Retry_After="120",
    )
    client = _new(server, tmp_path)
    client.sync_once()
    requests = list(server.requests)
    state = (client.download_dir / downloader.HEALTH_NAME).read_bytes()
    restarted = _new(server, tmp_path).sync_once()
    assert restarted.failed == 1 and 110 <= restarted.retry_after <= 121
    assert server.requests == requests
    assert (client.download_dir / downloader.HEALTH_NAME).read_bytes() == state


def test_opt_in_accepts_video_preview_and_preserves_correct_extension(server, tmp_path):
    item = server.items[2]["imgInfo"]
    item["originalExists"] = False
    client = _new(server, tmp_path, previews=True)
    result = client.sync_once()
    assert result.previews == 2 and result.originals == 2
    video = client.download_dir / "2026/12/img-003-preview.mp4"
    assert video.read_bytes() == FILE_BYTES["img-003-preview.mp4"]


def test_link_also_advertised_as_thumbnail_cannot_satisfy_original(server, tmp_path):
    client = _new(server, tmp_path, previews=True)
    img = server.items[0]["imgInfo"]
    img["links"]["original"] = img["links"]["largeThumbnail"]
    result = client.sync_once(1)
    assert result.originals == 0 and result.pending == 1 and result.previews == 1


def test_legacy_timestamp_and_outer_listing_id_preserve_local_layout(server, tmp_path):
    from datetime import datetime, timezone

    item = server.items[0]
    img = item["imgInfo"]
    item["contentId"] = img.pop("contentId")
    img.pop("shootingTime")
    img["shooting_time"] = int(
        datetime(2025, 7, 1, tzinfo=timezone.utc).timestamp() * 1000
    )
    client = _new(server, tmp_path)
    assert client.sync_once(1).originals == 1
    assert (client.download_dir / "2025/07/img-001.jpg").read_bytes() == FILE_BYTES[
        "img-001.jpg"
    ]
