import base64
import hashlib
import io

import pytest

from image_canon.transfer import DownloadError, digest_file


@pytest.mark.parametrize(
    "algorithm,expected",
    [
        ("crc32", "cbf43926"),
        ("crc32c", "e3069283"),
        ("crc64nvme", "ae8b14860a799888"),
    ],
)
def test_s3_crc_checks_against_standard_check_vectors(algorithm, expected):
    payload = b"123456789"
    header = f"x-amz-checksum-{algorithm}"
    encoded = base64.b64encode(bytes.fromhex(expected)).decode()
    assert (
        digest_file(io.BytesIO(payload), {header: encoded})
        == hashlib.sha256(payload).hexdigest()
    )
    with pytest.raises(DownloadError, match="checksum"):
        digest_file(io.BytesIO(b"123456788"), {header: encoded})
