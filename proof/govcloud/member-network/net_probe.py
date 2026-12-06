"""Network probe run inside the proof VPC (app subnet). Stdlib only.

Talks to the RDS endpoint at the PostgreSQL wire-protocol level to show:
TCP 5432 is reachable, TLS is negotiated, a plain (non-TLS) startup is
refused (rds.force_ssl), and TCP 22 is blocked. Never sends a password.
"""

import os
import socket
import ssl
import struct

HOST = os.environ["DB_HOST"]
PORT = int(os.environ.get("DB_PORT", "5432"))
SSL_REQUEST = struct.pack("!ii", 8, 80877103)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"closed after {len(buf)} of {n} bytes")
        buf += chunk
    return buf


def tcp_5432():
    with socket.create_connection((HOST, PORT), timeout=5) as s:
        return {"connected": True, "peer": s.getpeername()[0]}


def tls():
    with socket.create_connection((HOST, PORT), timeout=5) as s:
        s.sendall(SSL_REQUEST)
        reply = recv_exact(s, 1)
        if reply != b"S":
            return {"ssl_reply": reply.decode("latin-1")}
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # protocol check only; no credentials are sent
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        with ctx.wrap_socket(s) as t:
            return {"ssl_reply": "S", "version": t.version(), "cipher": t.cipher()[0]}


def plain_startup():
    params = b"user\0ftlgov_probe\0database\0postgres\0\0"
    body = struct.pack("!i", 196608) + params
    with socket.create_connection((HOST, PORT), timeout=5) as s:
        s.sendall(struct.pack("!i", len(body) + 4) + body)
        kind = recv_exact(s, 1).decode("latin-1")
        length = struct.unpack("!i", recv_exact(s, 4))[0]
        payload = recv_exact(s, length - 4)
    if kind != "E":
        # e.g. 'R' = the server asked for authentication; we stop here, no password is sent.
        return {"message_type": kind}
    fields = {f[:1].decode("latin-1"): f[1:].decode("utf-8", "replace") for f in payload.split(b"\0") if f}
    return {"message_type": "E", "code": fields.get("C"), "message": fields.get("M")}


def tcp_22():
    try:
        with socket.create_connection((HOST, 22), timeout=3):
            return {"connected": True}
    except OSError as exc:
        return {"connected": False, "error": f"{type(exc).__name__}: {exc}"}


def handler(event, context):
    out = {}
    for name, fn in (("tcp_5432", tcp_5432), ("tls", tls), ("plain_startup", plain_startup), ("tcp_22", tcp_22)):
        try:
            out[name] = fn()
        except Exception as exc:  # noqa: BLE001 - the error text is the evidence
            out[name] = {"error": f"{type(exc).__name__}: {exc}"}
    return out
