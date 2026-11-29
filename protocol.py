"""
Iesha Khabra protocol.py 
length-delimited JSON over TCP

every message is a 4-byte big-endian length followed by that many bytes of
UTF-8 JSON. Binary values (signatures) are base64 strings inside the JSON
"""

import json
import struct

MAX_MESSAGE = 64 * 1024


def send_json(sock, obj: dict) -> None:
    data = json.dumps(obj).encode("utf-8")
    sock.sendall(struct.pack("!I", len(data)) + data)


def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def recv_json(sock) -> dict:
    (length,) = struct.unpack("!I", _recv_exact(sock, 4))
    if length > MAX_MESSAGE:
        raise ValueError("message too large")
    return json.loads(_recv_exact(sock, length).decode("utf-8"))
