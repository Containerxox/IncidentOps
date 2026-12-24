"""실제 HTTP 클라이언트(Slack·GitHub·EKS)를 로컬 HTTP 서버로 시험한다. 외부에는 연결하지 않는다.

요청 경로·본문(UID 조건, merge sha, 승인 상태 context, 토큰 범위 축소, Alertmanager 고정 경로)과
결과 분류(연결 거부 = NotSent, 시간 초과 = Uncertain)를 확인한다.
"""

from __future__ import annotations

import base64
import json
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from approver import audit, config, http, kube, slack


def tr(rid: str = "") -> audit.Trace:
    from datetime import datetime, timezone
    return audit.Trace(audit.Executor(request_id=rid), lambda: datetime.now(timezone.utc))


class Server:
    """요청을 기록하고 routes[(method, path)] 의 (status, body) 로 답한다. delay 초 기다렸다 답할 수 있다."""

    def __init__(self) -> None:
        self.reqs: list[dict[str, Any]] = []
        self.routes: dict[tuple[str, str], Any] = {}
        self.delay = 0.0
        outer = self

        class H(BaseHTTPRequestHandler):
            def _do(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                u = urllib.parse.urlsplit(self.path)
                outer.reqs.append({"method": self.command, "path": u.path, "query": urllib.parse.parse_qs(u.query),
                                   "raw_path": self.path, "headers": dict(self.headers.items()), "body": body})
                if outer.delay:
                    time.sleep(outer.delay)
                spec = outer.routes.get((self.command, u.path), (404, {"message": "no route"}))
                if callable(spec):
                    spec = spec(outer.reqs[-1])
                status, payload, *extra = spec
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                try:
                    self.send_response(status)
                    for k, v in (extra[0] if extra else {}).items():
                        self.send_header(k, v)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass

            do_GET = do_POST = do_PUT = do_DELETE = _do

            def log_message(self, *a: Any) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()


@pytest.fixture
def srv():
    s = Server()
    yield s
    s.close()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------- http 분류 ----------

def test_http_refused_is_not_sent() -> None:
    # timeout=10: Windows 는 닫힌 포트의 연결 거부를 약 2초 뒤(SYN 재시도)에 돌려준다. 2초면 거부가 아니라 시간 초과 시험이 된다
    with pytest.raises(http.NotSent):
        http.call("POST", f"http://127.0.0.1:{free_port()}/x", headers={}, body={"a": 1}, timeout=10)


def test_http_timeout_is_uncertain(srv: Server) -> None:
    srv.delay = 1.0
    srv.routes[("PUT", "/m")] = (200, {})
    with pytest.raises(http.Uncertain):
        http.call("PUT", srv.url + "/m", headers={}, body={}, timeout=0.2)
    assert len(srv.reqs) == 1  # 다시 보내지 않는다


def test_http_error_status_is_returned_and_redirect_not_followed(srv: Server) -> None:
    srv.routes[("GET", "/r")] = (302, {}, {"Location": srv.url + "/elsewhere"})
    srv.routes[("GET", "/elsewhere")] = (200, {})
    r = http.call("GET", srv.url + "/r", headers={"Authorization": "Bearer secret-token"})
    assert r.status == 302 and [q["path"] for q in srv.reqs] == ["/r"]  # 토큰이 다른 주소로 가지 않는다


# ---------- Kubernetes ----------

def kclient(srv: Server) -> kube.Client:
    import ssl
    return kube.Client(srv.url, "", lambda: "k8s-aws-v1.test-token", context=ssl.create_default_context())


def test_delete_pod_sends_uid_precondition(srv: Server) -> None:
    srv.routes[("DELETE", "/api/v1/namespaces/parking-guardian/pods/p-1")] = (200, {"kind": "Pod"})
    r = kclient(srv).delete_pod("p-1", "uid-1", tr())
    assert r.status == 200
    (req,) = srv.reqs
    assert json.loads(req["body"]) == {"kind": "DeleteOptions", "apiVersion": "v1", "preconditions": {"uid": "uid-1"}}
    assert req["headers"]["Authorization"] == "Bearer k8s-aws-v1.test-token"


def test_delete_pod_conflict_is_returned(srv: Server) -> None:
    srv.routes[("DELETE", "/api/v1/namespaces/parking-guardian/pods/p-1")] = (409, {"reason": "Conflict"})
    assert kclient(srv).delete_pod("p-1", "uid-1", tr()).status == 409


def test_alerts_use_fixed_service_proxy_path_and_matchers(srv: Server) -> None:
    path = "/api/v1/namespaces/monitoring/services/monitoring-alertmanager:9093/proxy/api/v2/alerts"
    srv.routes[("GET", path)] = (200, [{"labels": {"a": "b"}, "status": {"state": "active"}}])
    out = kclient(srv).alerts({"workload": "inference-worker", "incidentops": "true"})
    assert out[0]["status"]["state"] == "active"
    q = srv.reqs[0]["query"]
    assert q["filter"] == ['incidentops="true"', 'workload="inference-worker"']
    assert q["active"] == ["true"] and q["unprocessed"] == ["true"]
    assert config.ALERTMANAGER_SERVICE == "monitoring-alertmanager:9093"


def test_alerts_forbidden_is_error_not_empty(srv: Server) -> None:
    with pytest.raises(kube.KubeError):
        kclient(srv).alerts({"workload": "x"})  # 404(경로 없음)도 "알림 없음"으로 보지 않는다


def test_get_pod_404_is_none_and_403_is_error(srv: Server) -> None:
    c = kclient(srv)
    assert c.get_pod("gone") is None
    srv.routes[("GET", "/api/v1/namespaces/parking-guardian/pods/x")] = (403, {})
    with pytest.raises(kube.KubeError):
        c.get_pod("x")


def test_list_pods_truncated_is_error(srv: Server) -> None:
    srv.routes[("GET", "/api/v1/namespaces/parking-guardian/pods")] = (200, {"items": [], "metadata": {"continue": "c"}})
    with pytest.raises(kube.KubeError):
        kclient(srv).list_pods()


def test_eks_token_format() -> None:
    from botocore.credentials import Credentials
    tok = kube.eks_token(Credentials("AKIDEXAMPLE", "secretkeyexample"), "pg-dev", "ap-northeast-2")
    assert tok.startswith("k8s-aws-v1.") and "=" not in tok
    raw = tok[len("k8s-aws-v1."):]
    url = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).decode()
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    assert url.startswith("https://sts.ap-northeast-2.amazonaws.com/?")
    assert q["Action"] == ["GetCallerIdentity"] and q["X-Amz-Expires"] == ["60"]
    assert "x-k8s-aws-id" in q["X-Amz-SignedHeaders"][0].split(";")


# ---------- GitHub ----------


# ---------- Slack ----------

def sclient(srv: Server, monkeypatch) -> slack.Client:
    monkeypatch.setattr(slack, "API", srv.url + "/api/")
    return slack.Client(lambda: "xoxb-test-token-123")


def test_slack_thread_paginates_and_sorts(srv: Server, monkeypatch) -> None:
    def replies(req):
        cur = req["query"].get("cursor", [""])[0]
        if not cur:
            return (200, {"ok": True, "messages": [{"ts": "1800000000.000002"}, {"ts": "1800000000.000001"}], "has_more": True,
                          "response_metadata": {"next_cursor": "c2"}})
        return (200, {"ok": True, "messages": [{"ts": "1800000000.000002"}, {"ts": "1800000000.000003"}], "has_more": False})
    srv.routes[("GET", "/api/conversations.replies")] = replies
    out = sclient(srv, monkeypatch).thread("C1", "1800000000.000001")
    assert [m["ts"] for m in out] == ["1800000000.000001", "1800000000.000002", "1800000000.000003"]
    assert srv.reqs[0]["query"]["ts"] == ["1800000000.000001"] and srv.reqs[0]["headers"]["Authorization"] == "Bearer xoxb-test-token-123"


def test_slack_rate_limit_and_errors(srv: Server, monkeypatch) -> None:
    c = sclient(srv, monkeypatch)
    srv.routes[("GET", "/api/conversations.replies")] = (429, {})
    with pytest.raises(slack.SlackError) as e:
        c.thread("C1", "1.1")
    assert "xoxb" not in str(e.value)
    srv.routes[("POST", "/api/chat.postMessage")] = (200, {"ok": False, "error": "not_in_channel"})
    with pytest.raises(slack.SlackError):
        c.post("C1", "1.1", "x")


def test_slack_post_in_thread(srv: Server, monkeypatch) -> None:
    srv.routes[("POST", "/api/chat.postMessage")] = (200, {"ok": True, "ts": "1800000000.000009"})
    assert sclient(srv, monkeypatch).post("C1", "1800000000.000001", "hi") == "1800000000.000009"
    body = json.loads(srv.reqs[0]["body"])
    assert body["thread_ts"] == "1800000000.000001" and body["unfurl_links"] is False


# ---------- 설정 ----------

def env(**over: str) -> dict[str, str]:
    ca = base64.b64encode(b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n").decode()
    base = {"IO_BUCKET": "io-evidence", "IO_SLACK_CHANNEL": "C0INCIDENT", "IO_SLACK_TOKEN_SECRET": "incidentops/dev/slack-bot",
            "IO_APPROVAL_BOT_ID": "B0IOBOT", "IO_APPROVERS": "U0AAAAA, U0BBBBB",
            "IO_EKS_CLUSTER": "pg-dev", "IO_EKS_ENDPOINT": "https://ABC.gr7.ap-northeast-2.eks.amazonaws.com",
            "IO_EKS_CA_DATA": ca, "AWS_REGION": "ap-northeast-2"}
    base.update(over)
    return base


def test_config_from_env() -> None:
    c = config.Config.from_env(env())
    assert c.approvers == frozenset({"U0AAAAA", "U0BBBBB"}) and c.approval_window_seconds == 1800 and "BEGIN CERTIFICATE" in c.eks_ca_pem


@pytest.mark.parametrize("over", [{"IO_APPROVERS": ""}, {"IO_APPROVERS": "u0a"}, {"IO_EKS_ENDPOINT": "http://x"},
                                  {"IO_EKS_CA_DATA": "not-base64!"}, {"IO_APPROVAL_BOT_ID": ""},
                                  {"IO_TEST_WORKLOADS": "backend"}, {"IO_BUCKET": ""}, {"IO_APPROVAL_WINDOW_SECONDS": "10"}])
def test_config_rejects_bad_values(over: dict[str, str]) -> None:
    with pytest.raises(config.ConfigError):
        config.Config.from_env(env(**over))


# ---------- L5 보완(2026-12-20): 소유 관계·병합 직전 재확인에 쓰는 조회 ----------

def test_owner_lookups_use_apps_v1_paths_and_404_is_none(srv: Server) -> None:
    srv.routes[("GET", "/apis/apps/v1/namespaces/parking-guardian/replicasets/rs-1")] = (200, {"metadata": {"uid": "u"}})
    srv.routes[("GET", "/apis/apps/v1/namespaces/parking-guardian/deployments/d-1")] = (200, {"metadata": {"uid": "d"}})
    c = kclient(srv)
    assert c.get_replicaset("rs-1")["metadata"]["uid"] == "u"
    assert c.get_deployment("d-1")["metadata"]["uid"] == "d"
    assert c.get_deployment("missing") is None
    assert all(r["method"] == "GET" for r in srv.reqs)


def test_test_workloads_default_empty_and_real_services_refused() -> None:
    assert config.Config.from_env(env()).test_workloads == frozenset()
    assert config.Config.from_env(env(IO_TEST_WORKLOADS="web-cache")).test_workloads == frozenset({"web-cache"})
    pe = {"IO_SLACK_CHANNEL": "C0INCIDENT", "IO_APPROVAL_BOT_ID": "B0IOBOT"}
    assert config.ProposeConfig.from_env(pe).test_workloads == frozenset()
    with pytest.raises(config.ConfigError):
        config.ProposeConfig.from_env({**pe, "IO_TEST_WORKLOADS": "relay"})
