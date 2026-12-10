"""Launch the offline citizen scanner with Python 3.10+."""
import json
import os
import sqlite3
from sandbox.attachments import inspect_bytes
from contextlib import closing
from graph.cases import open_cases
from review.service import setup, operate, submit
from collections import deque
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from time import monotonic

from reporting.pack import incident_pack
from risk.scanner import scan
from verify.provider import enrich

PAGE = (Path(__file__).parent / "web/public/scanner.html").read_bytes()
recent: deque[float] = deque()


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(12)

    def log_message(self, *_):
        pass

    def reply(self, code, body, kind="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        host=self.headers.get("Host","")
        valid={f"127.0.0.1:{self.server.server_port}",f"localhost:{self.server.server_port}"}
        if host not in valid or self.headers.get("Origin", "http://"+host)!="http://"+host:
            self.reply(403,b'{"detail":"Use the local Scam Shield address."}')
            return False
        now = monotonic()
        while recent and recent[0] <= now-60:
            recent.popleft()
        if len(recent) >= 120:
            self.reply(429, b'{"detail":"Wait one minute and retry."}')
            return False
        recent.append(now)
        return True

    def do_GET(self):
        if self.allowed():
            path = self.path.split("?", 1)[0]
            if path in ("/analyst","/report","/casework.css","/language.js","/case-desk.html","/case-desk"):
                filename={"/case-desk.html":"case-desk.html","/case-desk":"case-desk.html","/analyst":"analyst.html","/report":"submit.html","/casework.css":"casework.css","/language.js":"language.js"}[path]
                content=(Path(__file__).parent / "web/public" / filename).read_bytes()
                self.reply(200,content,{".css":"text/css",".js":"application/javascript",".html":"text/html"}[Path(filename).suffix])
            elif path in ("/", "/scanner.html"):
                self.reply(200, PAGE.replace(b"</main>", (Path(__file__).parent/"web/local-tools.html").read_bytes()+b"</main>").replace(b"</main>",b'<nav><a href="/report">Contribute a report</a> &middot; <a href="/analyst">Analyst review</a></nav></main>'), "text/html")
            else:
                self.reply(404, b'{}')

    def do_POST(self):
        if not self.allowed():
            return
        if self.path in ("/attachment/image","/attachment/apk"):
            if self.headers.get_content_type() != "application/octet-stream":
                return self.reply(415,b'{"detail":"Choose a file."}')
            try:
                size=int(self.headers.get("Content-Length","0"))
                kind=self.path.rsplit("/",1)[1]
                limit=(4 if kind=="image" else 16)*1024*1024
                if not 0<size<=limit: return self.reply(413,b'{"detail":"Choose a smaller file."}')
                result=inspect_bytes(kind,self.rfile.read(size))
                return self.reply(200,json.dumps(result).encode())
            except (RuntimeError,ValueError) as error:
                return self.reply(503,json.dumps({"detail":str(error)}).encode())
        if self.path not in ("/scan","/report","/review"):
            return self.reply(404, b'{}')
        if self.headers.get_content_type() != "application/json":
            return self.reply(415, b'{"detail":"Use JSON."}')
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 32768:
                return self.reply(413, b'{"detail":"Shorten the message."}')
            data = json.loads(self.rfile.read(size))
            if self.path in ("/review","/report"):
                if not isinstance(data,dict): raise ValueError()
                with closing(open_cases(os.environ.get("SCAM_SHIELD_DB","casework.sqlite3"))) as db:
                    setup(db)
                    result=(operate if self.path=="/review" else submit)(db,data)
                return self.reply(200,json.dumps(result).encode())
            message = data.get("message") if isinstance(data, dict) else None
            if not isinstance(message,str) or not message.strip() or len(message)>8000:
                raise ValueError()
        except PermissionError as error:
            return self.reply(403,json.dumps({"detail":str(error)}).encode())
        except sqlite3.Error:
            return self.reply(503,b'{"detail":"Database unavailable. Check the local setup."}')
        except (ValueError, RecursionError) as error:
            return self.reply(400,json.dumps({"detail": str(error) if isinstance(error,ValueError) and not isinstance(error,json.JSONDecodeError) and str(error) else "Check your input and retry."}).encode())
        result = enrich(scan(message))
        result["incident_pack"] = incident_pack(result["flags"])
        self.reply(200, json.dumps(result).encode())


if __name__ == "__main__":
    print("Open http://127.0.0.1:8765 to use Scam Shield. Press Ctrl+C to stop.", flush=True)
    HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
