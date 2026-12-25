#!/usr/bin/env python3
"""Minimal OpenAI-compatible upstream for local Privacy Mask testing.

It logs every request body to stderr so you can confirm the gateway sent
masked placeholders, then echoes the last user message back as the assistant
reply so the plugin can restore placeholders in the response.
"""

import gzip
import json
import sys
import time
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

    def write_body(self, status, content_type, data, headers=None):
        if "gzip" in (self.headers.get("Accept-Encoding") or "").lower():
            data = gzip.compress(data)
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(data)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, status, body):
        data = json.dumps(body).encode("utf-8")
        self.write_body(status, "application/json", data)

    def send_sse(self, events, done=False):
        chunks = []
        for event in events:
            chunks.append(b"data: " + json.dumps(event, separators=(",", ":")).encode("utf-8") + b"\n\n")
        if done:
            chunks.append(b"data: [DONE]\n\n")
        data = b"".join(chunks)
        self.write_body(200, "text/event-stream; charset=utf-8", data, {"Cache-Control": "no-cache"})

    def send_named_sse(self, events):
        chunks = []
        for event in events:
            name = event.get("type", "")
            chunks.append(b"event: " + name.encode("utf-8") + b"\ndata: " + json.dumps(event, separators=(",", ":")).encode("utf-8") + b"\n\n")
        data = b"".join(chunks)
        self.write_body(200, "text/event-stream; charset=utf-8", data, {"Cache-Control": "no-cache"})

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
        path = self.path.split("?", 1)[0].rstrip("/")
        if "[[mock:slow]]" in text:
            time.sleep(2)
        if "[[mock:plain]]" in text:
            self.write_body(502, "text/html; charset=utf-8", b"<html><body>upstream error</body></html>")
            return
        if "[[mock:large-sse]]" in text:
            large = "A" * 300000
            self.send_sse([{"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": large}}])
            return
        if payload.get("stream"):
            if path.endswith("/messages"):
                self.send_sse([
                    {"type": "message_start", "message": {
                        "id": "msg_mock", "type": "message", "role": "assistant",
                        "model": payload.get("model", "mock-model"), "content": [],
                        "stop_reason": None, "stop_sequence": None,
                        "usage": {"input_tokens": 1, "output_tokens": 1},
                    }},
                    {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                    {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}},
                    {"type": "content_block_stop", "index": 0},
                    {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 1}},
                    {"type": "message_stop"},
                ])
                return
            if path.endswith("/chat/completions"):
                base = {
                    "id": "chatcmpl_mock", "object": "chat.completion.chunk", "created": 0,
                    "model": payload.get("model", "mock-model"),
                }
                self.send_sse([
                    {**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": text}, "finish_reason": None}]},
                    {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
                ], done=True)
                return
        if path.endswith("/responses"):
            if payload.get("stream"):
                message = {
                    "id": "msg_mock", "type": "message", "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": text, "annotations": []}],
                }
                response = {
                    "id": "resp_mock", "object": "response", "status": "completed",
                    "model": payload.get("model", "mock-model"), "output": [message],
                    "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
                }
                self.send_named_sse([
                    {"type": "response.created", "response": {**response, "status": "in_progress", "output": []}},
                    {"type": "response.output_item.added", "output_index": 0, "item": {**message, "status": "in_progress", "content": []}},
                    {"type": "response.content_part.added", "item_id": "msg_mock", "output_index": 0, "content_index": 0,
                     "part": {"type": "output_text", "text": "", "annotations": []}},
                    {"type": "response.output_text.delta", "item_id": "msg_mock", "output_index": 0, "content_index": 0, "delta": text},
                    {"type": "response.output_text.done", "item_id": "msg_mock", "output_index": 0, "content_index": 0, "text": text},
                    {"type": "response.content_part.done", "item_id": "msg_mock", "output_index": 0, "content_index": 0,
                     "part": {"type": "output_text", "text": text, "annotations": []}},
                    {"type": "response.output_item.done", "output_index": 0, "item": message},
                    {"type": "response.completed", "response": response},
                ])
                return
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
