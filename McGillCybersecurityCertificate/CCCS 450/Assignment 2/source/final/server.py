import socket
from datetime import datetime, timezone
from common import GROUP_ID, VERSION, b64e
import os
from protocol import server_handshake

HOST = "127.0.0.1"
PORT = 5050

if __name__ == "__main__":
    startup_session_id = b64e(os.urandom(16))
    print(f"CCCS450 server | groupID={GROUP_ID} | time={datetime.now(timezone.utc).isoformat()} | version={VERSION} | sessionID={startup_session_id}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(1)
        print(f"Listening on {HOST}:{PORT}")
        conn, addr = s.accept()
        with conn:
            server_handshake(conn)
