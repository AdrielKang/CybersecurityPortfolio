import os
import socket
import sys
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import GROUP_ID, b64e, recv_frame, send_frame
from protocol import USED_NONCES, USED_SESSIONS, make_hello, server_handshake


def _new_hello():
    """Create one validly structured hello whose exact bytes/fields can be replayed."""
    session_id = b64e(os.urandom(16))
    nonce = os.urandom(32)
    ephemeral = x25519.X25519PrivateKey.generate()
    ephemeral_public = ephemeral.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return make_hello("alice", "client", session_id, nonce, ephemeral_public)


def _submit_hello(hello, *, weak):
    """Send a hello and return the server's first response type, if any.

    The server proceeds to wait for CLIENT_AUTH after sending SERVER_HELLO. Closing
    the client side then ends this deliberately partial handshake cleanly.
    """
    client_sock, server_sock = socket.socketpair()
    client_sock.settimeout(1.0)
    server_result = []
    worker = threading.Thread(
        target=lambda: server_result.append(server_handshake(server_sock, GROUP_ID, weak=weak)),
        daemon=True,
    )
    worker.start()
    response_type = None
    try:
        send_frame(client_sock, hello)
        try:
            response = recv_frame(client_sock)
            response_type = response.get("type")
        except (ConnectionError, OSError, ValueError, socket.timeout):
            response_type = None
    finally:
        try:
            client_sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        client_sock.close()
        worker.join(timeout=2)
        try:
            server_sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        server_sock.close()
    return response_type


@pytest.fixture(autouse=True)
def clear_replay_state():
    USED_SESSIONS.clear()
    USED_NONCES.clear()
    yield
    USED_SESSIONS.clear()
    USED_NONCES.clear()


def test_part3_replay_is_accepted_by_weak_version():
    """The intentionally weak server accepts the same CLIENT_HELLO twice."""
    hello = _new_hello()

    first_response = _submit_hello(hello, weak=True)
    replay_response = _submit_hello(hello, weak=True)

    assert first_response == "SERVER_HELLO"
    assert replay_response == "SERVER_HELLO", (
        "Weak server should accept the replay at the initial hello stage"
    )


def test_part3_same_replay_is_rejected_by_hardened_version():
    """The final server accepts the first hello and rejects the exact same replay."""
    hello = _new_hello()

    first_response = _submit_hello(hello, weak=False)
    replay_response = _submit_hello(hello, weak=False)

    assert first_response == "SERVER_HELLO"
    assert replay_response is None, "Hardened server must reject replay before SERVER_HELLO"


def test_part3_weakness_is_isolated_to_weak_flag():
    """A fresh hello still gets rejected as a replay after it was used by hardened mode."""
    hello = _new_hello()
    assert _submit_hello(hello, weak=False) == "SERVER_HELLO"
    assert _submit_hello(hello, weak=False) is None
