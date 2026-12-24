#!/usr/bin/env python3
"""Minimal OpenAI-compatible upstream for local Privacy Mask testing.

It logs every request body to stderr so you can confirm the gateway sent
masked placeholders, then echoes the last user message back as the assistant
reply so the plugin can restore placeholders in the response.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def message_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "".join(parts)
    return ""


def last_user_text(payload):
    messages = payload.get("messages") or []
    for message in reversed(messages):
        if isinstance(message, dict) and message.get("role") == "user":
            return message_text(message.get("content"))
    if isinstance(payload.get("input"), str):
        return payload["input"]
    if isinstance(payload.get("input"), list):
        for item in reversed(payload["input"]):
            if isinstance(item, dict):
                text = message_text(item.get("content"))
                if text:
                    return text
    return ""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("mock-upstream %s - %s\n" % (self.address_string(), fmt % args))

    def send_json(self, status, body):
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.rstrip("/").endswith("/models"):
            self.send_json(200, {"object": "list", "data": [{"id": "mock-model", "object": "model"}]})
            return
        self.send_json(404, {"error": {"message": "not found"}})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length)
        sys.stderr.write("mock-upstream request %s: %s\n" % (self.path, raw.decode("utf-8", "replace")))
        sys.stderr.flush()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_json(400, {"error": {"message": "invalid JSON"}})
            return
        text = last_user_text(payload)
        if self.path.rstrip("/").endswith("/responses"):
            self.send_json(200, {
                "id": "resp_mock",
                "object": "response",
                "status": "completed",
                "model": payload.get("model", "mock-model"),
                "output": [{
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": text}],
                }],
            })
            return
        self.send_json(200, {
            "id": "chatcmpl_mock",
            "object": "chat.completion",
            "created": 0,
            "model": payload.get("model", "mock-model"),
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": text},
                "finish_reason": "stop",
            }],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        })


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
