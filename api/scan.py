"""Vercel Python serverless function for stateless /scan processing."""

import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = str(Path(__file__).resolve().parent.parent)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from reporting.pack import incident_pack  # noqa: E402
from risk.scanner import scan  # noqa: E402
from verify.provider import enrich  # noqa: E402


class handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def _reply(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.headers.get_content_type() != "application/json":
            return self._reply(415, {"detail": "Use JSON."})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 32768:
                return self._reply(413, {"detail": "Shorten the message."})
            data = json.loads(self.rfile.read(size))
            message = data.get("message") if isinstance(data, dict) else None
            if not isinstance(message, str) or not message.strip() or len(message) > 8000:
                raise ValueError("Check your input and retry.")
        except (ValueError, RecursionError) as error:
            msg = str(error) if isinstance(error, ValueError) and not isinstance(error, json.JSONDecodeError) and str(error) else "Check your input and retry."
            return self._reply(400, {"detail": msg})

        result = enrich(scan(message))
        result["incident_pack"] = incident_pack(result["flags"])
        self._reply(200, result)
