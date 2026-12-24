"""Test client run inside the proof VPC (app subnet). Stdlib only.

event["action"]:
  waf    send each of event["requests"] ({name, path, headers}) to the ALB
  flood  GET the ALB from several threads until it answers 403 or time runs out
  tls    handshake with the ALB and NLB: TLS 1.2 on P-256, and the client's default
"""

import os
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPSConnection

ALB, NLB = os.environ["ALB_HOST"], os.environ["NLB_HOST"]


def tls_context(tls12_p256=False):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # self-signed proof certificate; nothing secret is sent
    if tls12_p256:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
        ctx.set_ecdh_curve("prime256v1")
    return ctx


def get(path, headers=None):
    conn = HTTPSConnection(ALB, timeout=10, context=tls_context())
    try:
        # The common rule set blocks requests with no User-Agent.
        conn.request("GET", path, headers={"User-Agent": "ftlgov-proof", **(headers or {})})
        return conn.getresponse().status
    finally:
        conn.close()


def handshake(host, weak):
    with socket.create_connection((host, 443), timeout=10) as raw:
        with tls_context(weak).wrap_socket(raw, server_hostname=host) as tls:
            return {"version": tls.version(), "cipher": tls.cipher()[0]}


def attempt(fn, *args):
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - the error text is the evidence
        return {"error": f"{type(exc).__name__}: {exc}"}


def handler(event, context):
    if event["action"] == "waf":
        return {r["name"]: attempt(get, r["path"], r.get("headers")) for r in event["requests"]}
    if event["action"] == "tls":
        return {
            f"{name}-{kind}": attempt(handshake, host, kind == "tls12-p256")
            for name, host in (("alb", ALB), ("nlb", NLB))
            for kind in ("tls12-p256", "default")
        }
    if event["action"] == "flood":
        started, codes = time.time(), {}
        with ThreadPoolExecutor(10) as pool:
            while time.time() - started < 150 and "403" not in codes:
                for code in pool.map(lambda _: str(attempt(get, "/flood")), range(50)):
                    codes[code] = codes.get(code, 0) + 1
        return {"codes": codes, "seconds": round(time.time() - started)}
    raise ValueError(event["action"])
