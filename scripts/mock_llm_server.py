#!/usr/bin/env python3
"""Minimal OpenAI-compatible chat completions mock for VirtMirror acceptance."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json

class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print("[mock-llm]", fmt % args)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        # Never echo Authorization
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"error":"missing key"}')
            return
        try:
            data = json.loads(body.decode() or "{}")
        except Exception:
            data = {}
        user = ""
        for m in data.get("messages") or []:
            if m.get("role") == "user":
                user = m.get("content") or ""
        if "ping" in user.lower() and "EVIDENCE" not in user:
            content = "pong"
        else:
            content = json.dumps({
                "verdict": "risk",
                "severity": "high",
                "summary": "发现特权容器与对外端口转发，建议收紧配置",
                "rationale": "证据中存在 security.privileged=true 以及 listen 0.0.0.0 的 proxy 设备",
                "recommendations": [
                    "关闭 security.privileged",
                    "将 proxy listen 改为 127.0.0.1 或内网地址",
                    "避免挂载 /etc 下敏感文件"
                ]
            }, ensure_ascii=False)
        resp = {
            "id": "chatcmpl-mock",
            "object": "chat.completion",
            "model": data.get("model") or "mock-model",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}]
        }
        raw = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

if __name__ == "__main__":
    host, port = "127.0.0.1", 18080
    print(f"mock LLM on http://{host}:{port}/v1")
    HTTPServer((host, port), H).serve_forever()
