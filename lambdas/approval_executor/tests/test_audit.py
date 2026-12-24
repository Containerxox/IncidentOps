"""C3 감사 기록: 계획과 실제 요청의 구분, 결과 구분, 기록 저장 실패, 실행하지 않은 요청의 반복 기록."""

from __future__ import annotations

import json
import logging
import threading
from types import SimpleNamespace

import pytest
from fakes import APPROVER, CH, INC, POD, REQ, RID, STATE_KEY, UID, World, T0
from test_clients import Server, kclient, srv, tr  # noqa: F401 - fixture
from test_failures import AID, ready_pod
from approver import audit, http
from approver.kube import KubeError
from approver.service import action_key, approval_key
from approver.state import Conflict
from approver.store import Precondition, Unavailable

DEL = {"system": "kubernetes", "operation": "pod_delete", "method": "DELETE",
       "path": f"/api/v1/namespaces/parking-guardian/pods/{POD}", "condition": {"uid": UID}}


def rec(w: World, aid: str = AID) -> dict:
    return w.store.json(action_key(INC, aid))


def attempts(w: World) -> list[dict]:
    return [w.store.json(k) for k in w.store.keys("actions/attempts/")]


def ops(r: dict) -> list[tuple]:
    return [(c["operation"], c["outcome"], c["http_status"]) for c in r["api_calls"]]


# ---------- 실행 기록 ----------

def test_pod_delete_record_links_investigation_approval_lambda_and_real_call() -> None:
    w, root = ready_pod()
    out = w.execute(root, at=21, rid=RID)
    r, st = rec(w), w.state()
    assert out["lambda_request_id"] == RID and r["executor"]["request_id"] == RID and r["record_version"] == 2
    assert r["trace"] == {"task_id": "task-1", "match_method": "webhook_id", "evidence_prefix": st["prefix"],
                          "request_id": REQ}
    assert r["approval"]["user"] == APPROVER and r["approved"]["approved_at"] == "2026-12-19T03:20:00.000Z"
    assert r["approved"]["message_ts"] == root and len(r["approved"]["message_sha256"]) == 64
    assert r["planned_calls"] == [DEL] and r["result_code"] == "ok" and r["pod_uid"] == UID
    (c,) = r["api_calls"]
    assert {k: c[k] for k in DEL} == DEL and (c["outcome"], c["http_status"]) == ("response", 200)


@pytest.mark.parametrize("result,status,code,outcome,http_status", [
    (200, "executed", "ok", "response", 200), (409, "external", "target_replaced", "response", 409),
    (404, "external", "target_replaced", "response", 404), (403, "failed", "api_rejected", "response", 403),
    (503, "uncertain", "unknown", "response", 503), (http.NotSent("x"), "failed", "not_sent", "not_sent", None),
    (http.Uncertain("x"), "uncertain", "unknown", "unknown", None), (RuntimeError("x"), "uncertain", "unknown", "unknown", None)])
def test_delete_result_codes(result, status, code, outcome, http_status) -> None:
    w, root = ready_pod()
    w.kube.delete_result = result
    assert w.execute(root, at=21)["result"] == status
    r = rec(w)
    assert (r["status"], r["result_code"]) == (status, code) and ops(r) == [("pod_delete", outcome, http_status)]
    assert w.execute(root, at=22)["result"] == "previous" and len(w.kube.deletes) == 1


def test_success_text_does_not_claim_recovery() -> None:
    w, root = ready_pod()
    w.execute(root, at=21)
    text = w.slack.posts[-1]["text"]
    assert "[조치 실행 성공]" in text and "아직 확인 전" in text and "복구 실행 완료" not in text


# ---------- 실제 클라이언트가 보낸 요청과 기록이 같은가 ----------

def test_recorded_delete_equals_what_server_received(srv: Server) -> None:  # noqa: F811
    path = "/api/v1/namespaces/parking-guardian/pods/p-1"
    audit_id = "0f0f0f0f-1111-4222-8333-123456789012"
    srv.routes[("DELETE", path)] = (200, {"kind": "Pod", "metadata": {"uid": UID}, "spec": {"env": "SECRET-BODY"}}, {"Audit-Id": audit_id})
    t = tr(RID)
    kclient(srv).delete_pod("p-1", UID, t)
    (c,), (q,) = t.calls, srv.reqs
    assert (c["method"], c["path"]) == (q["method"], q["raw_path"])
    assert c["condition"] == json.loads(q["body"])["preconditions"]
    assert c["server_request_id"] == audit_id and c["response_uid"] == UID
    assert q["headers"]["User-Agent"] == f"incidentops-approver/{RID}"
    assert not any(x in json.dumps(c) for x in ("SECRET-BODY", "127.0.0.1", "Authorization", "test-token"))


def test_timeout_is_recorded_as_unknown_without_status(srv: Server) -> None:  # noqa: F811
    srv.delay = 0.6
    c = kclient(srv)
    c._timeout = 0.15
    t = tr()
    with pytest.raises(http.Uncertain):
        c.delete_pod("p-1", UID, t)
    assert (t.calls[0]["outcome"], t.calls[0]["http_status"]) == ("unknown", None) and len(srv.reqs) == 1


def test_malformed_response_ids_are_dropped() -> None:
    r = http.Response(200, json.dumps({"metadata": {"uid": "x token=1"}, "merged": True, "sha": 7}).encode(), {"Audit-Id": "a b\nc"})
    assert audit.response_ids(r) == {}
    assert audit.response_ids(http.Response(200, b"[1]", {})) == {}


def test_executor_from_lambda_context_has_no_arn() -> None:
    ctx = SimpleNamespace(aws_request_id=RID, function_name="incidentops-dev-approval", function_version="$LATEST",
                          log_stream_name="2026/12/21/[$LATEST]0123abcd", invoked_function_arn="arn:aws:lambda:r:123456789012:function:f")
    assert audit.Executor.of(ctx).record() == {"request_id": RID, "function": "incidentops-dev-approval", "version": "$LATEST",
                                               "log_stream": "2026/12/21/[$LATEST]0123abcd"}
    assert audit.Executor.of(None).record()["request_id"] == ""


# ---------- 기록 저장 실패·중단: 변경 요청은 한 번뿐이다 ----------

class Killed(BaseException):
    """Lambda 강제 종료(시간 초과)."""


@pytest.mark.parametrize("sent", [True, False])
def test_killed_during_request_leaves_plan_only_and_is_never_guessed(sent: bool) -> None:
    w, root = ready_pod()

    def die():
        raise Killed()
    if sent:
        w.kube.on_delete = die
    else:
        w.kube.delete_pod = lambda *a: die()
    with pytest.raises(Killed):
        w.execute(root, at=21, rid=RID)
    r = rec(w)
    assert r["status"] == "executing" and r["planned_calls"] == [DEL] and r["api_calls"] is None and r["result_code"] is None
    n = len(w.kube.deletes)
    assert w.execute(root, at=27, rid="second")["result"] == "uncertain"
    r = rec(w)
    assert r["api_calls"] is None and r["result_code"] == "unknown" and len(w.kube.deletes) == n
    assert r["executor"]["request_id"] == RID and r["repair"]["request_id"] == "second" and r["repair"]["source"] == "read_check"
    assert w.state()["approval_executor"]["last"]["api_calls"] is None


def fail_puts(w: World, times: int, *, stored: bool = False, exc: Exception | None = None) -> dict:
    """실행 결과 기록(If-Match)의 처음 times 번을 실패시킨다. stored 면 저장은 됐는데 응답만 잃은 것이다."""
    n = {"n": 0}
    real = w.store.put

    def put(key, data, **kw):
        if key == action_key(INC, AID) and kw.get("if_match"):
            n["n"] += 1
            if n["n"] <= times:
                if stored:
                    real(key, data, **kw)
                raise exc or Unavailable("put")
        return real(key, data, **kw)
    w.store.put = put
    return n


@pytest.mark.parametrize("stored,puts", [(False, 2), (True, 1)])
def test_result_save_is_retried_or_verified_without_second_delete(stored: bool, puts: int) -> None:
    w, root = ready_pod()
    n = fail_puts(w, 1, stored=stored)
    out = w.execute(root, at=21)
    assert out["result"] == "executed" and out["recorded"] is True and rec(w)["status"] == "executed"
    assert n["n"] == puts + 1 and len(w.kube.deletes) == 1  # +1: 게시한 결과 보고서를 기록에 덧붙이는 쓰기


def test_result_save_failure_keeps_calls_in_state_and_restores_record() -> None:
    w, root = ready_pod()
    fail_puts(w, 2)
    assert w.execute(root, at=21, rid=RID)["recorded"] is False
    last = w.state()["approval_executor"]["last"]
    assert rec(w)["status"] == "executing" and last["result_code"] == "ok" and last["api_calls"][0]["http_status"] == 200
    assert w.execute(root, at=27, rid="second")["result"] == "executed"
    r = rec(w)
    assert r["api_calls"] == last["api_calls"] and r["repair"]["source"] == "state" and r["finished_at"] == last["finished_at"]
    assert r["result_code"] == "ok" and len(w.kube.deletes) == 1


def test_both_record_and_state_failure_is_uncertain_not_guessed() -> None:
    w, root = ready_pod()
    fail_puts(w, 2)
    real, n = w.store.put, {"n": 0}

    def put(key, data, **kw):
        if key == STATE_KEY:
            n["n"] += 1
            if n["n"] > 1:
                raise Conflict("경합")
        return real(key, data, **kw)
    w.store.put = put
    assert w.execute(root, at=21)["recorded"] is False
    w.store.put = real
    assert w.execute(root, at=27)["result"] == "uncertain"
    assert rec(w)["api_calls"] is None and len(w.kube.deletes) == 1


def test_result_save_does_not_overwrite_record_changed_by_other_run() -> None:
    w, root = ready_pod()
    w.kube.on_delete = lambda: w.store.seed(action_key(INC, AID), {**rec(w), "status": "uncertain", "by": "other"})
    assert w.execute(root, at=21)["recorded"] is False
    assert rec(w)["by"] == "other" and len(w.kube.deletes) == 1


# ---------- 실행하지 않은 요청 ----------

def test_rejections_share_one_object_with_first_last_and_count() -> None:
    w = World()
    root = w.registered()
    for i, at in enumerate((16, 17, 18.5)):
        assert w.execute(root, at=at, rid=f"r{i}")["result"] == "rejected"
    (a,) = attempts(w)
    assert a["count"] == 3 and a["result"] == "not_executed" and a["api_calls"] == [] and a["result_code"] == "approval_rejected"
    assert (a["first_rejected_at"], a["last_rejected_at"]) == ("2026-12-19T03:16:00.000Z", "2026-12-19T03:18:30.000Z")
    assert (a["first_request_id"], a["last_request_id"]) == ("r0", "r2") and a["task_id"] == "task-1" and a["action_id"] == AID
    assert not w.kube.deletes and not w.store.keys("actions/INC-")


def test_different_reasons_get_different_objects() -> None:
    w, root = ready_pod()
    w.kube.fail_alerts = True
    assert w.execute(root, at=21)["result"] == "error"
    w.kube.fail_alerts, w.kube.alert_list = False, []
    assert w.execute(root, at=21)["result"] == "rejected"
    assert {(a["stage"], a["result_code"]) for a in attempts(w)} == {("verify", "check_unavailable"), ("verify", "target_changed")}
    assert all(a["approval"]["consumed"] is False and a["approval"]["user"] == APPROVER for a in attempts(w))


def test_target_changed_after_approval_consumed_is_recorded() -> None:
    w, root = ready_pod()
    n = {"n": 0}

    def on_alerts():
        n["n"] += 1
        if n["n"] == 2:  # 실행 직전 재검증
            w.kube.alert_list = []
    w.kube.on_alerts = on_alerts
    assert w.execute(root, at=21)["result"] == "rejected"
    (a,) = attempts(w)
    assert (a["stage"], a["result_code"], a["approval"]["consumed"]) == ("preflight", "target_changed", True)
    assert not w.kube.deletes


@pytest.mark.parametrize("prefix,stage,consumed", [("actions/approvals/", "consume", None), ("actions/INC-", "record", True)])
def test_write_failure_before_execution_is_recorded_as_not_executed(prefix, stage, consumed) -> None:
    w, root = ready_pod()

    def boom(key, kw):
        if key.startswith(prefix):
            raise Unavailable("put")
    w.store.before_put = boom
    assert w.execute(root, at=21)["result"] == "error" and not w.kube.deletes
    (a,) = attempts(w)
    assert (a["stage"], a["result_code"], a["approval"]["consumed"]) == (stage, "record_unavailable", consumed)


def test_plan_changed_and_state_changed_codes() -> None:
    w, root = ready_pod()
    w.slack.msgs[root]["edited"] = {"user": "U1", "ts": "1.1"}
    w.execute(root, at=21)
    w.edit_state(lambda s: s.update(status="resolved"))
    w.execute(root, at=21)
    assert sorted(a["result_code"] for a in attempts(w)) == ["plan_changed", "state_changed"]


def test_no_attempt_when_execution_record_exists_retry_or_unknown_incident() -> None:
    w, root = ready_pod()
    w.kube.on_delete = lambda: w.execute(root)  # 실행 중 재요청 -> retry
    assert w.execute(root, at=21)["result"] == "executed"
    assert w.execute(root, at=22)["result"] == "previous"
    assert w.svc().handle({"op": "execute", "channel": CH, "thread_ts": "1700000000.000001"})["result"] == "rejected"
    assert not attempts(w) and len(w.kube.deletes) == 1


@pytest.mark.parametrize("exc", [Unavailable("put"), Precondition("put")])
def test_attempt_save_failure_keeps_rejection(caplog, exc) -> None:
    caplog.set_level(logging.INFO, logger="approver")
    w = World()
    root = w.registered()

    def boom(key, kw):
        if key.startswith("actions/attempts/"):
            raise exc
    w.store.before_put = boom
    assert w.execute(root, at=16)["result"] == "rejected"
    assert not w.kube.deletes and not attempts(w) and '"attempt_record": "' in caplog.text


def new_attempt() -> audit.Attempt:
    return audit.Attempt(stage="approval", incident_id=INC, action_id=AID)


def save(w: World, rid: str) -> str:
    return audit.save_attempt(w.store, new_attempt(), "approval_rejected", "사유 token=abc123", audit.Executor(request_id=rid), T0, lambda s: None)


def test_lost_response_of_same_request_is_not_counted_twice() -> None:
    w = World()
    assert save(w, "r1") == "created" and save(w, "r1") == "same_request" and save(w, "r2") == "repeated"
    (a,) = attempts(w)
    assert a["count"] == 2 and "abc123" not in json.dumps(a)


def test_unreadable_attempt_is_not_overwritten() -> None:
    w = World()
    key = audit.attempt_key(new_attempt(), "approval_rejected")
    w.store.seed(key, b"not json")
    assert save(w, "r1") == "failed" and w.store.objs[key][0] == b"not json"


@pytest.mark.parametrize("exists", [False, True])
def test_concurrent_attempts_are_all_counted(exists: bool) -> None:
    """강제 경합: 첫 쓰기 2개가 모두 도착한 뒤에만 진행시킨다. 조건부 쓰기가 없으면 하나가 사라진다."""
    w = World()
    if exists:
        save(w, "r0")
    bar, lock, seen = threading.Barrier(2, timeout=10), threading.Lock(), {"n": 0}

    def gate(key, kw):
        if bool(kw["if_none_match"]) is exists:  # 갱신은 조건(If-Match) 유무와 관계없이 모두 붙잡는다
            return
        with lock:
            seen["n"] += 1
            wait = seen["n"] <= 2
        if wait:
            bar.wait()
    w.store.before_put = gate
    out: list[str] = []
    ts = [threading.Thread(target=lambda r=r: out.append(save(w, r))) for r in ("a", "b")]
    [t.start() for t in ts]
    [t.join(20) for t in ts]
    (a,) = attempts(w)
    assert a["count"] == (3 if exists else 2) and sorted(out) == (["repeated", "repeated"] if exists else ["created", "repeated"])


# ---------- 권한 범위·누출·로그 ----------

def test_writes_stay_in_allowed_prefixes_and_have_no_secret(caplog) -> None:
    caplog.set_level(logging.INFO, logger="approver")
    w, root = ready_pod()
    w.kube.delete_result = 403
    w.execute(root, at=21, rid=RID)
    w2 = World()
    r2 = w2.registered()
    w2.execute(r2, at=16, rid=RID)

    def bad_alerts(m):
        raise KubeError("x password=hunter2xx 123456789012")
    w2.kube.alerts = bad_alerts
    w2.approve(r2, 17)
    w2.execute(r2, at=18, rid=RID)
    keys = set(w.store.puts) | set(w2.store.puts)
    assert keys and all(k.startswith(("actions/", "state/open/")) for k in keys)
    blob = "".join(v[0].decode() for s in (w.store, w2.store) for k, v in s.objs.items() if k.startswith("actions/")) + caplog.text
    for s in ("hunter2xx", "Bearer", "https://", "?per_page"):
        assert s not in blob, s
    assert RID in caplog.text  # 숫자 12자리로 끝나는 요청 ID 도 로그에서 가려지지 않는다
    line = next(json.loads(r.getMessage()) for r in caplog.records if '"finished"' in r.getMessage())
    assert [c["operation"] for c in line["api_calls"]] == ["pod_delete"] and line["request_id"] == RID


def test_approval_object_has_no_plan_of_calls() -> None:
    w, root = ready_pod()
    w.execute(root, at=21)
    a = w.store.json(approval_key(CH, rec(w)["approval"]["ts"]))
    assert "planned_calls" not in a and "api_calls" not in a  # 승인 소비 기록을 실행으로 읽지 않게 한다
