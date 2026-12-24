"""L9 이미지 시험용 가짜 서버. 표준 라이브러리만 쓴다. 실제 AWS·Slack·Kubernetes·Ops Agent 를 흉내 내고 요청을 모두 센다.

9000(HTTP): S3(조건부 쓰기), Secrets Manager, CloudWatch Logs, Prometheus, Loki, 시험용 /_state·/_ctl
443(HTTPS, 가짜 CA): slack.com, webhook.fake   6443(HTTPS): Kubernetes API   8443(HTTPS, 신뢰하지 않는 CA): webhook.fake
"""
import base64, hashlib, json, re, ssl, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

L = threading.Lock()
S3, COUNT, HOOKS, SLACK, LOGS, PUTS = {}, {}, [], [], [], {}
CTL = {"webhook_status": 200, "webhook_hold": 0, "loki_hold": 0, "webhook_url": "https://webhook.fake/hook", "big_logs": False}
NS, POD = "parking-guardian", "inference-worker-7d9f8c6b5-abcde"
ACCT = "1234" * 3


def count(k):
    with L:
        COUNT[k] = COUNT.get(k, 0) + 1


def meta(name, **kw):
    return {"name": name, "namespace": NS, "uid": "u-1", **kw}


def pod():
    oom = {"terminated": {"reason": "OOMKilled", "exitCode": 137, "startedAt": "2026-12-21T00:00:00Z", "finishedAt": "2026-12-21T00:10:00Z"}}
    return {"metadata": meta(POD, labels={"app.kubernetes.io/name": "inference-worker"}),
            "spec": {"nodeName": "n1", "containers": [{"name": "inference-worker", "image": "r/w:1", "env": [{"name": "DB_PASSWORD", "value": "env-plain-secret"}],
                                                          "resources": {"limits": {"memory": "512Mi"}}}],
                     "initContainers": [{"name": "fetch-models", "image": "aws-cli:2", "command": ["sh", "-c", "init-command-secret"]}]},
            "status": {"phase": "Running", "initContainerStatuses": [{"name": "fetch-models", "ready": True, "restartCount": 1, "image": "aws-cli:2", "imageID": "",
                                                                          "state": {"terminated": {"reason": "Completed", "exitCode": 0}}, "lastState": oom}],
                       "containerStatuses": [{"name": "inference-worker", "ready": False, "restartCount": 3, "image": "r/w:1", "imageID": "",
                                                "state": {"waiting": {"reason": "CrashLoopBackOff"}}, "lastState": oom}]}}


def lst(kind, items):
    return {"kind": kind + "List", "apiVersion": "v1", "metadata": {}, "items": items}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    role = "http"

    def log_message(self, *a):
        pass

    def send(self, code, body=b"", ctype="application/json", **h):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in h.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def body(self):
        b = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if "aws-chunked" in (self.headers.get("Content-Encoding") or ""):
            out = b""
            while b:
                line, b = b.split(b"\r\n", 1)
                n = int(line.split(b";")[0], 16)
                if n == 0:
                    break
                out, b = out + b[:n], b[n + 2:]
            return out
        return b

    def do(self):
        try:
            getattr(self, "on_" + self.role)()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass

    do_GET = do_PUT = do_POST = do_HEAD = do

    def on_http(self):
        u, host = urlparse(self.path), (self.headers.get("Host") or "").split(":")[0]
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        target = self.headers.get("X-Amz-Target", "")
        if u.path == "/_state":
            with L:
                return self.send(200, {"s3": {k: v[0].decode() for k, v in S3.items()}, "puts": PUTS, "count": COUNT, "hooks": HOOKS, "slack": SLACK, "logs": LOGS})
        if u.path == "/_ctl":
            CTL.update(json.loads(self.body()))
            return self.send(200, {})
        if target.endswith("GetSecretValue"):
            name = json.loads(self.body())["SecretId"]
            count("secret:" + name)
            val = {"incidentops/dev/ops-agent-webhook": json.dumps({"url": CTL["webhook_url"], "secret": "fake-hmac-secret"}),
                   "incidentops/dev/slack-bot": json.dumps({"token": "xoxb-" + "fake-image-test"})}[name]
            return self.send(200, {"Name": name, "SecretString": val}, "application/x-amz-json-1.1")
        if target.endswith("PutLogEvents"):
            LOGS.append(json.loads(self.body()))
            return self.send(200, {}, "application/x-amz-json-1.1")
        if host.startswith("incidentops-evidence-yh."):
            return self.s3(unquote(u.path[1:]), q)
        if u.path == "/api/v1/query":
            count("prom")
            return self.send(200, {"status": "success", "data": {"result": [{"metric": {"pod": POD, "container": "inference-worker"}, "value": [time.time(), "1"]}]}})
        if u.path == "/api/v1/query_range":
            count("prom_range")
            t0, v = int(q["start"]), "0.2" if "rate(" in q["query"] else "500000000"
            return self.send(200, {"status": "success", "data": {"result": [{"metric": {"pod": POD, "container": "inference-worker"}, "values": [[t0 + 30 * i, v] for i in range(61)]}]}})
        if u.path == "/loki/api/v1/query_range":
            count("loki")
            time.sleep(CTL["loki_hold"])
            return self.send(200, {"status": "success", "data": {"result": [{"values": [["1", "job failed password=loki-secret-value"]]}]}})
        self.send(404, {"error": self.path})

    def s3(self, key, q):
        if self.command == "GET" and "list-type" in q:
            with L:
                ks = sorted(k for k in S3 if k.startswith(q.get("prefix", "")))
            x = "".join(f"<Contents><Key>{k}</Key><Size>1</Size></Contents>" for k in ks)
            return self.send(200, f'<?xml version="1.0"?><ListBucketResult><KeyCount>{len(ks)}</KeyCount><IsTruncated>false</IsTruncated>{x}</ListBucketResult>'.encode(), "application/xml")
        if self.command == "GET":
            with L:
                o = S3.get(key)
            if not o:
                return self.send(404, b"<Error><Code>NoSuchKey</Code></Error>", "application/xml")
            return self.send(200, o[0], ETag=o[1])
        data = self.body()
        with L:
            cur = S3.get(key)
            if (self.headers.get("If-None-Match") == "*" and cur) or (self.headers.get("If-Match") and (not cur or cur[1] != self.headers["If-Match"])):
                code = 412
            else:
                PUTS[key] = PUTS.get(key, 0) + 1
                S3[key] = (data, '"%s"' % hashlib.md5(data + str(PUTS[key]).encode()).hexdigest())
                code = 200
        if code == 412:
            return self.send(412, b"<Error><Code>PreconditionFailed</Code></Error>", "application/xml")
        self.send(200, b"", ETag=S3[key][1])

    def on_tls(self):
        b = json.loads(self.body() or b"{}")
        if (self.headers.get("Host") or "").startswith("slack.com"):
            SLACK.append(b)
            return self.send(200, {"ok": True, "ts": f"1700000000.{len(SLACK):06d}"})
        HOOKS.append(b)
        for _ in range(int(CTL["webhook_hold"] * 10)):
            time.sleep(0.1)
        self.send(CTL["webhook_status"], {"ok": True})

    def on_kube(self):
        p = urlparse(self.path).path
        if self.headers.get("Authorization") != "Bearer fake-sa-token":
            return self.send(401, {"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": 401, "reason": "Unauthorized"})
        count("kube:" + self.command)
        if p.endswith("/log"):
            count("kube_log")
            if CTL["big_logs"]:
                return self.send(200, (("x" * 300 + "\n") * 220).encode()[-65536:], "text/plain")
            return self.send(200, f"s3://pg-dev-models-{ACCT}/v1 failed\npassword=pod-secret-value\n".encode(), "text/plain")
        if p.endswith("/pods"):
            return self.send(200, lst("Pod", [pod()]))
        if p.endswith("/events"):
            return self.send(200, lst("Event", []))
        if "/deployments/" in p:
            return self.send(200, {"kind": "Deployment", "apiVersion": "apps/v1", "metadata": meta("inference-worker", generation=1),
                                   "spec": {"replicas": 1, "selector": {"matchLabels": {"app.kubernetes.io/name": "inference-worker"}},
                                            "template": {"metadata": {}, "spec": {"containers": [{"name": "inference-worker", "image": "r/w:1"}]}}}, "status": {}})
        self.send(404, {"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404})


def serve(port, role, cert=None):
    s = ThreadingHTTPServer(("", port), type("H" + role, (H,), {"role": role}))
    if cert:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(f"/pki/{cert}.crt", f"/pki/{cert}.key")
        s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=s.serve_forever, daemon=True).start()


serve(443, "tls", "srv")
serve(6443, "kube", "srv")
serve(8443, "tls", "bad")
serve(9000, "http")
print("ready", flush=True)
threading.Event().wait()
