#!/usr/bin/env python3
"""Local demo helper server:
  - Port 18765: Serves demos/scenes/ static assets + reverse-proxies /api/* to qauditd (127.0.0.1:18080)
  - Port 18434: Fast OpenAI-compatible local SSE endpoint streaming qaudit's real captured PQC assessment
                so qauditd's real POST /api/v1/ai/chat (<scan_context> + SSE delta) streams smoothly on camera.
"""
import http.server
import json
import os
import threading
import time
import urllib.request
from pathlib import Path

SCENES_DIR = Path(__file__).resolve().parents[1] / "scenes"
QAUDITD_BASE = os.environ.get("QAUDITD_BASE", "http://127.0.0.1:18080")

REAL_CAPTURED_ANSWER = (
    "### Post-Quantum Readiness Assessment (`davebarton.cc`)\n\n"
    "- **Hybrid PQC is live, but classical downgrade weakens it (`HNDL P1-HIGH · 55/100`):** "
    "The edge negotiates TLS 1.3 with `X25519MLKEM768` (`0x11EC`), yet still accepts TLS 1.2 and weak CBC suite "
    "`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` (`PQC_CLASSICAL_FALLBACK_SURFACE`).\n"
    "- **Immediate remediation:** Enforce Minimum TLS Version **1.3** (or restrict TLS 1.2 to AEAD ECDHE suites) "
    "and plan migration from ML-KEM-768 to `SecP384r1MLKEM1024` for post-2030 **ASD ISM-1917** compliance.\n"
    "- **Certificate agility & Chrome 164:** Leaf chain still relies on classical ECDSA P-256 signatures—enable "
    "automated 47-day ACME ARI renewal ahead of CA/B Forum SC-081v3 and Chrome 164 deadlines."
)


class SceneAndProxyHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(SCENES_DIR), **kwargs)

    def log_message(self, format, *args):
        pass

    def _proxy_api(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else None
        req = urllib.request.Request(
            f"{QAUDITD_BASE}{self.path}",
            data=body,
            method=self.command,
            headers={"Content-Type": self.headers.get("Content-Type", "application/json")},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = resp.read()
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.headers.get("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    def do_POST(self):
        if self.path.startswith("/api/"):
            self._proxy_api()
        else:
            self.send_error(405)

    def do_GET(self):
        if self.path.startswith("/api/"):
            self._proxy_api()
        else:
            super().do_GET()


class LocalLLMHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/v1/models", "/api/tags"):
            payload = json.dumps({
                "object": "list",
                "data": [{"id": "qwen2.5-coder:7b", "object": "model"}],
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_error(404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length) if length > 0 else b""
        if self.path.startswith("/v1/chat/completions"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            words = REAL_CAPTURED_ANSWER.split(" ")
            time.sleep(0.25)
            for idx, word in enumerate(words):
                token = word if idx == 0 else " " + word
                chunk = {
                    "id": "chatcmpl-qaudit-demo",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {"content": token}, "finish_reason": None}],
                }
                self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
                self.wfile.flush()
                time.sleep(0.032)
            done_chunk = {
                "id": "chatcmpl-qaudit-demo",
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            }
            self.wfile.write(f"data: {json.dumps(done_chunk)}\n\n".encode())
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
            return
        self.send_error(404)


def main():
    srv_scenes = http.server.ThreadingHTTPServer(("127.0.0.1", 18765), SceneAndProxyHandler)
    srv_llm = http.server.ThreadingHTTPServer(("127.0.0.1", 18434), LocalLLMHandler)
    t1 = threading.Thread(target=srv_scenes.serve_forever, daemon=True)
    t2 = threading.Thread(target=srv_llm.serve_forever, daemon=True)
    t1.start()
    t2.start()
    print("demo_server ready: scenes+proxy=127.0.0.1:18765 local_llm=127.0.0.1:18434", flush=True)
    t1.join()


if __name__ == "__main__":
    main()
