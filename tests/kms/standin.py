#!/usr/bin/env python3
"""Stand-ins for KES and Vault transit, for running tests/kms/run.sh where
the real servers are not available (CI runs the real ones).

  standin.py kes PORT CERT KEY CA      HTTPS, client certificate required
  standin.py vault PORT TOKEN          plain HTTP, X-Vault-Token checked

Keys are AES-256-GCM keys held in memory; KES binds the context as AAD.
"""
import base64, json, os, ssl, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEYS = {}
mode = sys.argv[1]


def seal(name, plain, aad):
    n = os.urandom(12)
    return n + AESGCM(KEYS[name]).encrypt(n, plain, aad)


def unseal(name, ct, aad):
    return AESGCM(KEYS[name]).decrypt(ct[:12], ct[12:], aad)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj=None, raw=None, ctype="application/json"):
        body = raw if raw is not None else (json.dumps(obj).encode() if obj is not None else b"")
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        n = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(n) if n else b""
        return json.loads(raw) if raw.strip() else {}

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def handle_any(self, method):
        try:
            (self.kes if mode == "kes" else self.vault)(method)
        except Exception as e:  # noqa: BLE001
            self.reply(400, {"message": "%s: %s" % (type(e).__name__, e)})

    def kes(self, method):
        p = self.path
        if p.startswith("/v1/key/create/"):
            name = p.rsplit("/", 1)[1]
            if name in KEYS:
                return self.reply(400, {"message": "key already exists"})
            KEYS[name] = os.urandom(32)
            return self.reply(200)
        if p.startswith("/v1/key/list/"):
            pat = p.rsplit("/", 1)[1].rstrip("*")
            lines = "".join(json.dumps({"name": k}) + "\n" for k in sorted(KEYS) if k.startswith(pat))
            return self.reply(200, raw=lines.encode(), ctype="application/x-ndjson")
        for op in ("encrypt", "decrypt"):
            if p.startswith("/v1/key/%s/" % op):
                name = p.rsplit("/", 1)[1]
                if name not in KEYS:
                    return self.reply(404, {"message": "key does not exist"})
                b = self.body()
                aad = base64.b64decode(b.get("context", ""))
                if op == "encrypt":
                    ct = seal(name, base64.b64decode(b["plaintext"]), aad)
                    return self.reply(200, {"ciphertext": base64.b64encode(ct).decode()})
                pt = unseal(name, base64.b64decode(b["ciphertext"]), aad)
                return self.reply(200, {"plaintext": base64.b64encode(pt).decode()})
        self.reply(404, {"message": "not found"})

    def vault(self, method):
        if self.headers.get("x-vault-token") != sys.argv[3]:
            return self.reply(403, {"errors": ["permission denied"]})
        p = self.path
        if p.startswith("/v1/transit/keys?list=true"):
            if not KEYS:
                return self.reply(404, {"errors": []})
            return self.reply(200, {"data": {"keys": sorted(KEYS)}})
        if p.startswith("/v1/transit/keys/"):
            name = p.rsplit("/", 1)[1]
            if method == "GET":
                if name not in KEYS:
                    return self.reply(404, {"errors": []})
                return self.reply(200, {"data": {"name": name, "type": "aes256-gcm96"}})
            KEYS.setdefault(name, os.urandom(32))
            return self.reply(204)
        for op in ("encrypt", "decrypt"):
            if p.startswith("/v1/transit/%s/" % op):
                name = p.rsplit("/", 1)[1]
                if name not in KEYS:
                    if op == "decrypt":
                        return self.reply(400, {"errors": ["encryption key not found"]})
                    KEYS[name] = os.urandom(32)  # as Vault: encrypt creates the key

                b = self.body()
                if op == "encrypt":
                    ct = seal(name, base64.b64decode(b["plaintext"]), b"")
                    return self.reply(200, {"data": {"ciphertext": "vault:v1:" + base64.b64encode(ct).decode()}})
                ct = base64.b64decode(b["ciphertext"].split(":", 2)[2])
                return self.reply(200, {"data": {"plaintext": base64.b64encode(unseal(name, ct, b"")).decode()}})
        self.reply(404, {"errors": []})


srv = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H)
if mode == "kes":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(sys.argv[3], sys.argv[4])
    ctx.load_verify_locations(sys.argv[5])
    ctx.verify_mode = ssl.CERT_REQUIRED
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
