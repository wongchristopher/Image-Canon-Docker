"""Prevent mock tests from making outbound network connections."""

import ipaddress
import socket

import pytest
from mock_server import MockServer


@pytest.fixture(autouse=True)
def loopback_only(monkeypatch, tmp_path):
    # macOS returns a symlinked temporary parent on some Python distributions.
    # Resolve the fixture before presenting it as a trusted test data directory.
    assert tmp_path.resolve().is_dir()
    original = socket.socket.connect

    def connect(sock, address):
        if isinstance(address, tuple):
            assert ipaddress.ip_address(address[0]).is_loopback, (
                "Tests prohibit outbound connections"
            )
        return original(sock, address)

    monkeypatch.setattr(socket.socket, "connect", connect)


@pytest.fixture
def tmp_path(tmp_path):
    return tmp_path.resolve()


@pytest.fixture
def server():
    mock = MockServer().start()
    try:
        yield mock
    finally:
        mock.stop()
