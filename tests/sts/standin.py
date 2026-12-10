#!/usr/bin/env python3
"""Test stand-ins for STS (M8): an OpenID Connect provider and an Open Policy Agent.

    standin.py PORT LOGFILE

OpenID Connect (issuer http://127.0.0.1:PORT):
  GET /.well-known/openid-configuration      discovery document
  GET /jwks                                  the signing key (RS256)
  GET /token?sub=S&policy=P&aud=A&ttl=SECS   mints an ID token (a test helper,
                                             not part of OpenID Connect)
  GET /token?...&tamper=1                    a token whose signature is wrong

Open Policy Agent:
  POST /v1/data/flashscribe/allow  {"input": {...}}  -> {"result": bool}
      allows reads (GetObject, ListBucket, ListAllMyBuckets, HeadBucket,
      GetBucketLocation) and nothing else; each input is appended to LOGFILE.
"""
import base64
import json
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

PORT = int(sys.argv[1])
LOG = sys.argv[2]
ISSUER = f"http://127.0.0.1:{PORT}"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KID = "test-key-1"
READS = {"s3:GetObject", "s3:ListBucket", "s3:ListAllMyBuckets", "s3:HeadBucket",
         "s3:GetBucketLocation"}


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def num(n):
    return b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))


def token(q):
    now = int(time.time())
    claims = {
        "iss": q.get("iss", ISSUER),
        "sub": q.get("sub", "someone"),
        "aud": q.get("aud", "flashscribe"),
        "iat": now,
        "exp": now + int(q.get("ttl", "3600")),
    }
    if "policy" in q:
        claims["policy"] = q["policy"]
    header = {"alg": "RS256", "typ": "JWT", "kid": KID}
    msg = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(claims).encode())}"
    sig = KEY.sign(msg.encode(), padding.PKCS1v15(), hashes.SHA256())
    if q.get("tamper"):
        sig = bytes([sig[0] ^ 1]) + sig[1:]
    return f"{msg}.{b64(sig)}"


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/.well-known/openid-configuration":
            return self.send(200, json.dumps({"issuer": ISSUER, "jwks_uri": f"{ISSUER}/jwks"}))
        if u.path == "/jwks":
            pub = KEY.public_key().public_numbers()
            return self.send(200, json.dumps({"keys": [
                {"kty": "RSA", "kid": KID, "use": "sig", "alg": "RS256",
                 "n": num(pub.n), "e": num(pub.e)}]}))
        if u.path == "/token":
            return self.send(200, token(q), "text/plain")
        self.send(404, "{}")

    def do_POST(self):
        n = int(self.headers.get("content-length", "0"))
        body = json.loads(self.rfile.read(n) or b"{}")
        if self.path != "/v1/data/flashscribe/allow":
            return self.send(404, "{}")
        inp = body.get("input", {})
        with open(LOG, "a") as f:
            f.write(json.dumps(inp) + "\n")
        self.send(200, json.dumps({"result": inp.get("action") in READS}))


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
