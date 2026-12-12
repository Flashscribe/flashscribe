"""A stand-in OTLP/HTTP collector: accepts POST /v1/traces (JSON), checks
each export against the OTLP protobuf schema when opentelemetry-proto is
installed (ids converted from OTLP/JSON's hex to protobuf JSON's base64, as
a collector does), and writes every span as one JSON line.

    python3 collector.py PORT OUT.jsonl
"""
import base64
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

try:
    from google.protobuf import json_format
    from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
        ExportTraceServiceRequest,
    )
except ImportError:  # schema check skipped
    json_format = None

PORT, OUT = int(sys.argv[1]), sys.argv[2]


def to_proto_json(body):
    """OTLP/JSON writes trace and span ids in hex; protobuf JSON in base64."""
    b = json.loads(json.dumps(body))
    for rs in b.get("resourceSpans", []):
        for ss in rs.get("scopeSpans", []):
            for s in ss.get("spans", []):
                for k in ("traceId", "spanId", "parentSpanId"):
                    if k in s:
                        s[k] = base64.b64encode(bytes.fromhex(s[k])).decode()
    return b


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        status, reply = 200, b"{}"
        try:
            if self.path != "/v1/traces":
                raise ValueError(f"unexpected path {self.path}")
            if not self.headers.get("content-type", "").startswith("application/json"):
                raise ValueError("not JSON")
            v = json.loads(body)
            if json_format is not None:
                json_format.Parse(json.dumps(to_proto_json(v)), ExportTraceServiceRequest())
            with open(OUT, "a") as f:
                for rs in v["resourceSpans"]:
                    res = {a["key"]: a["value"] for a in rs["resource"]["attributes"]}
                    for ss in rs["scopeSpans"]:
                        for s in ss["spans"]:
                            s["resource"] = res
                            s["apiKey"] = self.headers.get("x-api-key", "")
                            f.write(json.dumps(s) + "\n")
        except Exception as e:  # the exporter logs a failed export
            status, reply = 400, json.dumps({"error": str(e)}).encode()
            print(f"collector: refused an export: {e}", file=sys.stderr, flush=True)
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *a):
        pass


print("schema check:", "on" if json_format else "off (pip install opentelemetry-proto)", flush=True)
HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
