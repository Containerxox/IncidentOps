"""시험용 가짜 객체와 시나리오 구성: 조건부 쓰기 메모리 저장소, Slack 스레드, EKS(Pod·Alertmanager)."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from approver import actions, http
from approver.config import Config, ProposeConfig
from approver.propose import Deps as ProposeDeps, Proposer
from approver.audit import Executor, Trace
from approver.kube import KubeError, delete_call
from approver.service import Deps, Service
from approver.slack import SlackError
from approver.store import Precondition, Unavailable

GOLDEN = Path(__file__).resolve().parents[3] / "collector" / "internal" / "incident" / "testdata"
CH = "C0INCIDENT"
IOBOT = "B0IOBOT"
APPROVER = "U0APPROVER"
STATE_KEY = "state/open/dev/pg-dev/parking-guardian/inference-worker/oom.json"
REQ = "rq-0123456789abcdef"
INC = "INC-001"
POD = "inference-worker-7d9f8c6b5-abcde"
UID = "0f1e2d3c-4b5a-4987-8a1b-2c3d4e5f6a7b"
UID2 = "11111111-2222-4333-8444-555555555555"
RSUID = "aaaaaaaa-1111-4222-8333-444444444444"
DEPUID = "bbbbbbbb-1111-4222-8333-444444444444"
RS = "inference-worker-7d9f8c6b5"
RID = "7a1b2c3d-0000-4000-8000-123456789012"  # Lambda 요청 ID. 끝이 숫자 12자리(계정 ID 마스킹과 겹치는 형태)
ALERT_STARTS = "2026-12-19T02:59:00.000456789Z"  # Alertmanager 는 나노초까지 준다. 상태(golden)는 밀리초로 저장
T0 = datetime(2026, 12, 19, 3, 0, tzinfo=timezone.utc)  # 사건 시작
AID = actions.action_id(INC, {"pod": POD, "uid": UID})
PHRASE = actions.phrase(INC, AID)
EVIDENCE = "incidents/2026/12/INC-001/logs.txt"
SUMMARY = "## Root Cause\n원인 [추정] 메모리 누수\n\nIO-RECOMMEND: pod_delete workload=inference-worker cause=memory_leak\n"


def golden(name: str = "state_v1.json") -> dict[str, Any]:
    return json.loads((GOLDEN / name).read_text(encoding="utf-8"))


def ts_of(t: datetime, seq: int = 0) -> str:
    return f"{int(t.timestamp())}.{seq:06d}"


def make_cfg(**over: Any) -> Config:
    base = dict(bucket="io-evidence-test", slack_channel=CH, slack_token_secret="incidentops/dev/slack-bot",
                approval_bot_id=IOBOT, approvers=frozenset({APPROVER, "U0SECOND"}),
                eks_cluster="pg-dev", eks_endpoint="https://example.eks.amazonaws.com", eks_ca_pem="-----BEGIN CERTIFICATE-----",
                region="ap-northeast-2")
    base.update(over)
    return Config(**base)


class MemStore:
    """S3 조건부 쓰기 의미(If-Match·If-None-Match, ETag). 장애 주입 훅."""

    def __init__(self) -> None:
        self.objs: dict[str, tuple[bytes, str]] = {}
        self.lock = threading.Lock()
        self.puts: list[str] = []
        self.before_put: Callable[[str, dict[str, Any]], None] | None = None
        self.fail_get: set[str] = set()
        self._n = 0

    def seed(self, key: str, value: Any) -> None:
        data = value if isinstance(value, bytes) else (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
        with self.lock:
            self._n += 1
            self.objs[key] = (data, f'"{self._n}"')

    def json(self, key: str) -> Any:
        return json.loads(self.objs[key][0].decode("utf-8"))

    def get(self, key: str) -> tuple[bytes, str] | None:
        if key in self.fail_get:
            raise Unavailable("get " + key)
        with self.lock:
            return self.objs.get(key)

    def put(self, key: str, data: bytes, *, if_match: str | None = None, if_none_match: bool = False,
            content_type: str = "application/json") -> str:
        if self.before_put:
            self.before_put(key, {"if_match": if_match, "if_none_match": if_none_match, "data": data})
        with self.lock:
            cur = self.objs.get(key)
            if if_none_match and cur is not None:
                raise Precondition(key)
            if if_match is not None and (cur is None or cur[1] != if_match):
                raise Precondition(key)
            self._n += 1
            etag = f'"{self._n}-{hashlib.md5(data).hexdigest()[:6]}"'
            self.objs[key] = (data, etag)
            self.puts.append(key)
            return etag

    def list(self, prefix: str) -> list[str]:
        with self.lock:
            return sorted(k for k in self.objs if k.startswith(prefix))

    def keys(self, prefix: str) -> list[str]:
        return self.list(prefix)


class Clock:
    def __init__(self, t: datetime) -> None:
        self.t = t

    def __call__(self) -> datetime:
        return self.t

    def at(self, minutes: float) -> None:
        self.t = T0 + timedelta(minutes=minutes)


class FakeSlack:
    """채널 하나의 메시지들. thread(ts) 는 ts 가 속한 스레드를 돌려준다."""

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.msgs: dict[str, dict[str, Any]] = {}
        self.posts: list[dict[str, Any]] = []
        self.fail_post = False
        self.fail_read = False
        self.on_read: Callable[[], None] | None = None
        self._seq = 0

    def add(self, minutes: float, text: str, *, bot_id: str | None = None, user: str | None = None,
            thread_ts: str | None = None, **extra: Any) -> str:
        self._seq += 1
        ts = ts_of(T0 + timedelta(minutes=minutes), self._seq)
        m: dict[str, Any] = {"type": "message", "ts": ts, "text": text}
        if bot_id:
            m["bot_id"] = bot_id
        if user:
            m["user"] = user
        if thread_ts:
            m["thread_ts"] = thread_ts
        m.update(extra)
        self.msgs[ts] = m
        return ts

    def root_of(self, ts: str) -> str:
        m = self.msgs.get(ts)
        return str((m or {}).get("thread_ts") or ts)

    def thread(self, channel: str, ts: str) -> list[dict[str, Any]]:
        if self.on_read:
            self.on_read()
        if self.fail_read:
            raise SlackError("conversations.replies: ratelimited")
        if channel != CH or ts not in self.msgs:
            raise SlackError("conversations.replies: thread_not_found")
        root = self.root_of(ts)
        out = [m for t, m in self.msgs.items() if t == root or m.get("thread_ts") == root]
        return [copy.deepcopy(m) for m in sorted(out, key=lambda m: m["ts"])]

    def post(self, channel: str, thread_ts: str, text: str) -> str:
        if self.fail_post:
            raise SlackError("chat.postMessage: fail")
        self._seq += 1
        ts = ts_of(self.clock(), self._seq)
        self.msgs[ts] = {"type": "message", "ts": ts, "text": text, "bot_id": IOBOT, **({"thread_ts": thread_ts} if thread_ts else {})}
        self.posts.append({"channel": channel, "thread_ts": thread_ts, "text": text, "ts": ts})
        return ts

    def texts(self) -> str:
        return "\n".join(p["text"] for p in self.posts)


def pod(name: str = POD, uid: str = UID, *, ready: bool = False, reason: str | None = "OOMKilled",
        owner: tuple[str, ...] | None = ("ReplicaSet", RS, RSUID), tmpl: str = "7d9f8c6b5",
        namespace: str = "parking-guardian", deleting: bool = False, app: str = "inference-worker",
        state: dict[str, Any] | None = None, last: dict[str, Any] | None = None) -> dict[str, Any]:
    """reason 이 있으면 기본은 '이전 종료 = reason, 지금 = CrashLoopBackOff 대기'(반복 장애 중). state·last 로 직접 줄 수도 있다."""
    meta: dict[str, Any] = {"name": name, "namespace": namespace, "uid": uid,
                            "labels": {"pod-template-hash": tmpl, "app.kubernetes.io/name": app}}
    if owner:
        ref = {"apiVersion": "apps/v1", "kind": owner[0], "name": owner[1], "controller": True}
        if len(owner) > 2:
            ref["uid"] = owner[2]
        meta["ownerReferences"] = [ref]
    if deleting:
        meta["deletionTimestamp"] = "2026-12-19T03:20:00Z"
    cs: dict[str, Any] = {"name": "worker", "restartCount": 3, "state": {"running": {"startedAt": "2026-12-19T02:00:00Z"}}, "lastState": {}}
    if reason:
        cs["state"] = {"waiting": {"reason": "CrashLoopBackOff"}}
        cs["lastState"] = {"terminated": {"reason": reason}}
    if state is not None:
        cs["state"] = state
    if last is not None:
        cs["lastState"] = last
    cond = {"type": "Ready", "status": "True" if ready else "False", "lastTransitionTime": "2026-12-19T02:00:00Z"}
    return {"metadata": meta, "status": {"phase": "Running", "conditions": [cond], "containerStatuses": [cs]}}


def replicaset(name: str = RS, uid: str = RSUID, owner: tuple[str, ...] | None = ("Deployment", "inference-worker", DEPUID),
               namespace: str = "parking-guardian") -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name, "uid": uid, "namespace": namespace}
    if owner:
        meta["ownerReferences"] = [{"apiVersion": "apps/v1", "kind": owner[0], "name": owner[1], "uid": owner[2], "controller": True}]
    return {"metadata": meta}


def deployment(name: str = "inference-worker", uid: str = DEPUID, match: dict[str, str] | None = None,
               namespace: str = "parking-guardian") -> dict[str, Any]:
    sel = {"matchLabels": match if match is not None else {"app.kubernetes.io/name": name}}
    return {"metadata": {"name": name, "uid": uid, "namespace": namespace, "generation": 3},
            "spec": {"selector": sel, "replicas": 2}, "status": {"observedGeneration": 3, "updatedReplicas": 2}}


def alert(state: str = "active", **labels: str) -> dict[str, Any]:
    lb = {"alertname": "IO-oom", "incidentops": "true", "fault_class": "oom", "namespace": "parking-guardian",
          "workload": "inference-worker", "environment": "dev", "cluster": "pg-dev"}
    lb.update(labels)
    return {"labels": lb, "status": {"state": state}, "fingerprint": "fp1", "startsAt": ALERT_STARTS}


class FakeKube:
    def __init__(self) -> None:
        self.pods: dict[str, dict[str, Any]] = {POD: pod(), "inference-worker-7d9f8c6b5-zzzzz": pod("inference-worker-7d9f8c6b5-zzzzz", UID2, ready=True, reason=None)}
        self.replicasets: dict[str, dict[str, Any]] = {RS: replicaset()}
        self.deployments: dict[str, dict[str, Any]] = {"inference-worker": deployment()}
        self.alert_list: list[dict[str, Any]] = [alert()]
        self.deletes: list[tuple[str, str]] = []
        self.delete_result: Any = 200  # 상태 코드 또는 예외 인스턴스
        self.delete_removes = True
        self.fail_alerts = False
        self.fail_get = False
        self.on_alerts: Callable[[], None] | None = None
        self.alert_queries: list[dict[str, str]] = []
        self.on_delete: Callable[[], None] | None = None

    def alerts(self, matchers: dict[str, str]) -> list[dict[str, Any]]:
        self.alert_queries.append(dict(matchers))
        if self.on_alerts:
            self.on_alerts()
        if self.fail_alerts:
            raise KubeError("GET /api/v1/namespaces/monitoring/services/x/proxy: HTTP 403")
        return copy.deepcopy(self.alert_list)

    def get_pod(self, name: str) -> dict[str, Any] | None:
        if self.fail_get:
            raise KubeError("GET pod: 응답 없음")
        p = self.pods.get(name)
        return copy.deepcopy(p) if p else None

    def get_replicaset(self, name: str) -> dict[str, Any] | None:
        r = self.replicasets.get(name)
        return copy.deepcopy(r) if r else None

    def get_deployment(self, name: str) -> dict[str, Any] | None:
        d = self.deployments.get(name)
        return copy.deepcopy(d) if d else None

    def list_pods(self) -> list[dict[str, Any]]:
        return copy.deepcopy(list(self.pods.values()))

    def whoami(self) -> str:
        return "arn:aws:sts::123456789012:assumed-role/incidentops-dev-approval-executor/incidentops-dev-approval-executor"

    def delete_pod(self, name: str, uid: str, trace: Trace) -> http.Response:
        return trace.send(delete_call(name, uid), lambda: self._delete(name, uid))

    def _delete(self, name: str, uid: str) -> http.Response:
        self.deletes.append((name, uid))
        if self.on_delete:
            self.on_delete()
        r = self.delete_result
        cur = self.pods.get(name)
        if self.delete_removes and cur and cur["metadata"]["uid"] == uid and (isinstance(r, int) and r in (200, 202) or
                                                                              isinstance(r, http.Uncertain)):
            del self.pods[name]
        if isinstance(r, Exception):
            raise r
        return http.Response(r, b"{}")


def incident_state(**over: Any) -> dict[str, Any]:
    """L4 가 조사 요약을 보관한 직후(승인 요청 전)의 상태(golden 기반)."""
    st = golden()
    st["steps"] = {"evidence": "done", "investigation": "done", "summary": "done"}
    st.update({"task_id": "task-1", "match_method": "webhook_id",
               "investigation_event": {"status": "completed", "task_id": "task-1", "at": "2026-12-19T03:08:00.000Z"},
               "report": None, "event_handler": {"notice_ids": []}, "future_field": {"kept": True}})
    st.update(over)
    return st


class World:
    """한 사건의 시나리오. 시각은 분 단위(T0 = 사건 시작)."""

    def __init__(self, **state_over: Any) -> None:
        self.clock = Clock(T0 + timedelta(minutes=15))
        self.store = MemStore()
        self.slack = FakeSlack(self.clock)
        self.kube = FakeKube()
        self.cfg = make_cfg()
        self.pcfg = ProposeConfig(slack_channel=CH, approval_bot_id=IOBOT)
        self.store.seed(STATE_KEY, incident_state(**state_over))
        self.store.seed(EVIDENCE, b"worker OOMKilled\n")

    def svc(self) -> Service:
        return Service(self.cfg, Deps(store=self.store, slack=self.slack, kube=self.kube, now=self.clock, sleep=lambda s: None))

    def proposer(self) -> Proposer:
        return Proposer(self.pcfg, ProposeDeps(store=self.store, slack=self.slack, kube=self.kube, now=self.clock, sleep=lambda s: None))

    def propose(self, at: float | None = None, summary: str = SUMMARY, records: Any = None) -> Any:
        if at is not None:
            self.clock.at(at)
        return self.proposer().run(STATE_KEY, INC, REQ, summary, records=records)

    def state(self) -> dict[str, Any]:
        return self.store.json(STATE_KEY)

    def edit_state(self, fn: Callable[[dict[str, Any]], None]) -> None:
        st = self.state()
        fn(st)
        self.store.seed(STATE_KEY, st)

    def approve(self, root: str, minutes: float, text: str = PHRASE, user: str = APPROVER, **kw: Any) -> str:
        return self.slack.add(minutes, text, user=user, thread_ts=root, **kw)

    def execute(self, root: str, at: float | None = None, rid: str = "") -> dict[str, Any]:
        if at is not None:
            self.clock.at(at)
        return self.svc().handle({"op": "execute", "channel": CH, "thread_ts": root}, Executor(request_id=rid) if rid else None)

    def registered(self, minutes: float = 15) -> str:
        """L4 가 승인 요청을 게시한 직후의 정식 스레드 ts."""
        r = self.propose(at=minutes + 0.5)
        assert r.outcome == "posted", r
        return str(self.state()["thread"]["ts"])
