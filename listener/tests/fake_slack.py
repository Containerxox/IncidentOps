"""로컬 가짜 Slack: apps.connections.open(HTTP)과 Socket Mode(WebSocket). 공식 SDK 가 그대로 접속한다."""
from __future__ import annotations

import base64
import hashlib
import json
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP = "xapp-" + "1-A0FAKE-123-fakefakefake"
BOT = "xoxb-" + "1-2-fakefakefake"
TICKET = "SECRETTICKET"


class Conn:
    def __init__(self, sock):
        self.s, self.acks, self.open, self.lock = sock, [], True, threading.Lock()

    def frame(self, op, data):
        n = len(data)
        head = bytes([0x80 | op]) + (bytes([n]) if n < 126 else bytes([126]) + struct.pack("!H", n))
        with self.lock:
            self.s.sendall(head + data)

    def send(self, obj):
        self.frame(1, json.dumps(obj).encode())

    def _n(self, n):
        b = b""
        while len(b) < n:
            c = self.s.recv(n - len(b))
            if not c:
                raise ConnectionError
            b += c
        return b

    def loop(self):
        try:
            while True:
                a, b = self._n(2)
                n = b & 127
                if n == 126:
                    n = struct.unpack("!H", self._n(2))[0]
                mask = self._n(4) if b & 128 else b"\0" * 4
                d = bytes(x ^ mask[i % 4] for i, x in enumerate(self._n(n)))
                op = a & 15
                if op == 9:
                    self.frame(10, d)
                elif op == 1:
                    self.acks.append((time.monotonic(), json.loads(d)["envelope_id"]))
                elif op == 8:
                    break
        except (OSError, ConnectionError):
            pass
        self.open = False


class Slack:
    """errors 에 넣은 응답을 순서대로 돌려준다. 비면 정상 URL 을 준다. down=True 면 새 연결을 거절한다."""

    def __init__(self):
        self.conns, self.opens, self.errors, self.down, self.always = [], [], [], False, None
        me = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                me.opens.append((time.monotonic(), self.path, self.headers.get("Authorization")))
                e = me.errors.pop(0) if me.errors else me.always
                status, head, kind = 200, {}, "application/json"
                if me.down:
                    status, body, kind = 503, b"<html>unavailable</html>", "text/html"
                elif e == "ratelimited":
                    status, head, body = 429, {"Retry-After": "1"}, b'{"ok":false,"error":"ratelimited"}'
                elif e:
                    body = json.dumps({"ok": False, "error": e}).encode()
                else:
                    body = json.dumps({"ok": True, "url": f"ws://127.0.0.1:{me.port}/link/?ticket={TICKET}"}).encode()
                self.send_response(status)
                for k, v in {**head, "Content-Type": kind, "Content-Length": str(len(body))}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.base = f"http://127.0.0.1:{self.http.server_port}/api/"
        self.srv = socket.create_server(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        for t in (self.http.serve_forever, self._accept):
            threading.Thread(target=t, daemon=True).start()

    def _accept(self):
        while True:
            try:
                s, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(s,), daemon=True).start()

    def _serve(self, s):
        buf = b""
        while b"\r\n\r\n" not in buf:
            c = s.recv(4096)
            if not c:
                return
            buf += c
        if self.down:
            s.close()
            return
        key = next(x.split(b":", 1)[1].strip() for x in buf.split(b"\r\n") if x.lower().startswith(b"sec-websocket-key"))
        acc = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        s.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + b"\r\n\r\n")
        c = Conn(s)
        self.conns.append(c)
        c.send({"type": "hello", "num_connections": 1})
        c.loop()

    @property
    def cur(self):
        return self.conns[-1]

    def event(self, payload, env="env-1"):
        self.cur.send({"type": "events_api", "envelope_id": env, "accepts_response_payload": False, "payload": payload})

    def cut(self):
        """예고 없이 끊는다."""
        for c in self.conns:
            if c.open:
                try:
                    c.s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                c.s.close()

    def close(self):
        self.down = True
        self.cut()
        self.srv.close()
        self.http.shutdown()
        self.http.server_close()


def wait(cond, sec=15.0):
    end = time.monotonic() + sec
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False
