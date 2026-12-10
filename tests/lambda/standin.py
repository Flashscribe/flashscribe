#!/usr/bin/env python3
"""An Object Lambda webhook for tests.

    standin.py PORT LOGFILE

POST /swap   fetches inputS3Url, answers the content with its case swapped
             (content type text/plain, x-amz-meta-transformed: swapcase)
POST /bad    answers without the route and token
POST /err    forwards an error: x-amz-fwd-status 403, AccessDenied
Each event is appended to LOGFILE.
"""
import json
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1])
LOG = sys.argv[2]


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, code, body, headers):
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("content-length", "0"))
        event = json.loads(self.rfile.read(n))
        with open(LOG, "a") as f:
            f.write(json.dumps({"path": self.path, "auth": self.headers.get("authorization"), "event": event}) + "\n")
        ctx = event["getObjectContext"]
        tokens = {"x-amz-request-route": ctx["outputRoute"], "x-amz-request-token": ctx["outputToken"]}
        if self.path == "/err":
            return self.answer(200, b"", {**tokens, "x-amz-fwd-status": "403",
                                          "x-amz-fwd-error-code": "AccessDenied",
                                          "x-amz-fwd-error-message": "not for you"})
        original = urllib.request.urlopen(ctx["inputS3Url"]).read()
        body = original.decode("utf-8", "replace").swapcase().encode()
        if self.path == "/bad":
            return self.answer(200, body, {})
        self.answer(200, body, {**tokens, "content-type": "text/plain",
                                "x-amz-meta-transformed": "swapcase"})


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
