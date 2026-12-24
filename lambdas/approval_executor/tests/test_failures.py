"""실행 결과가 불확실하거나 S3 쓰기 일부가 실패할 때: 자동 재실행 없음, 기록 맞추기, 승인 상태 회수."""

from __future__ import annotations

from fakes import CH, INC, POD, STATE_KEY, UID, World
from approver import actions, http
from approver.service import action_key, approval_key
from approver.state import Conflict
from approver.store import Unavailable

AID = actions.action_id(INC, {"pod": POD, "uid": UID})


def ready_pod() -> tuple[World, str]:
    w = World()
    root = w.registered()
    w.approve(root, 20)
    return w, root


# ---------- Pod 삭제 결과 ----------

def test_delete_timeout_and_pod_gone_is_uncertain_not_executed_without_second_delete() -> None:
    """응답이 없었는데 Pod 가 사라졌다: Lambda 요청 때문인지 외부 작업 때문인지 모른다 -> uncertain(복구 완료로 기록하지 않는다)."""
    w, root = ready_pod()
    w.kube.delete_result = http.Uncertain("응답 없음(TimeoutError)")
    r = w.execute(root, at=21)
    assert r["result"] == "uncertain" and "확정할 수 없다" in r["detail"] and len(w.kube.deletes) == 1
    la = w.state()["last_action"]
    assert la["status"] == "uncertain" and la["pod_uid"] == UID
    assert w.execute(root, at=22)["result"] == "previous" and len(w.kube.deletes) == 1


def test_delete_timeout_and_pod_unchanged_is_uncertain_not_failed_not_retried() -> None:
    """한 번 조회해 아직 그대로여도 실패로 확정하지 않는다(요청이 늦게 처리될 수 있다)."""
    w, root = ready_pod()
    w.kube.delete_result = http.Uncertain("응답 없음")
    w.kube.delete_removes = False
    r = w.execute(root, at=21)
    assert r["result"] == "uncertain" and "실패로 확정하지 않는다" in r["detail"] and len(w.kube.deletes) == 1
    assert w.execute(root, at=22)["result"] == "previous" and len(w.kube.deletes) == 1


def test_delete_timeout_and_read_fails_is_uncertain_and_never_rerun() -> None:
    w, root = ready_pod()
    w.kube.delete_result = http.Uncertain("응답 없음")
    w.kube.delete_removes = False

    real = w.kube.get_pod
    calls = {"n": 0}

    def flaky(name):
        calls["n"] += 1
        if w.kube.deletes:
            raise __import__("approver.kube", fromlist=["KubeError"]).KubeError("GET pod: 응답 없음")
        return real(name)
    w.kube.get_pod = flaky
    r = w.execute(root, at=21)
    assert r["result"] == "uncertain"
    st = w.state()
    assert st["last_action"]["status"] == "uncertain" and st["pending_action"] is None
    assert "결과 확인 필요" in w.slack.posts[-1]["text"] and "다시 실행하지 않습니다" in w.slack.posts[-1]["text"]
    w.kube.get_pod = real
    assert w.execute(root, at=22)["result"] == "previous" and len(w.kube.deletes) == 1


def test_delete_not_sent_is_failed() -> None:
    w, root = ready_pod()
    w.kube.delete_result = http.NotSent("연결 실패")
    assert w.execute(root, at=21)["result"] == "failed"
    assert w.state()["last_action"]["status"] == "failed"


def test_delete_409_uid_mismatch_is_external_change() -> None:
    w, root = ready_pod()
    w.kube.delete_result = 409
    r = w.execute(root, at=21)
    assert r["result"] == "external" and "UID" in r["detail"] and len(w.kube.deletes) == 1
    assert w.state()["last_action"]["status"] == "external"  # Collector 는 executed 만 복구 확인한다
    assert "외부 변경" in w.slack.posts[-1]["text"] and "IncidentOps가 실행한 복구가 아닙니다" in w.slack.posts[-1]["text"]


def test_delete_404_is_external_change() -> None:
    w, root = ready_pod()
    w.kube.delete_result = 404
    assert w.execute(root, at=21)["result"] == "external"


def test_delete_5xx_unchanged_pod_is_uncertain() -> None:
    w, root = ready_pod()
    w.kube.delete_result = 500
    r = w.execute(root, at=21)
    assert r["result"] == "uncertain" and "아직 그대로" in r["detail"] and len(w.kube.deletes) == 1


# ---------- PR 병합 결과 ----------


# ---------- S3 쓰기 일부 실패·중단 지점 ----------

def test_crash_after_claim_blocks_until_stale_then_runs_once() -> None:
    w, root = ready_pod()
    w.edit_state(lambda s: s["approval_executor"].update(inflight={"action_id": AID, "plan_id": "p", "approval_ts": "x",
                                                                    "claimed_at": "2026-12-19T03:20:30.000Z"}))
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and "진행 중" in r["reason"] and not w.kube.deletes
    w.approve(root, 25.5)
    assert w.execute(root, at=26)["result"] == "executed" and len(w.kube.deletes) == 1  # 5분 뒤 이전 선점은 무시


def test_approval_consume_failure_releases_claim() -> None:
    w, root = ready_pod()

    def boom(key, kw):
        if key.startswith("actions/approvals/"):
            raise Unavailable("put")
    w.store.before_put = boom
    assert w.execute(root, at=21)["result"] == "error"
    assert not w.kube.deletes and w.state()["approval_executor"]["inflight"] is None


def test_crash_after_approval_consumed_requires_new_approval() -> None:
    w, root = ready_pod()

    def boom(key, kw):
        if key.startswith("actions/INC-"):
            raise Unavailable("put")
    w.store.before_put = boom
    assert w.execute(root, at=21)["result"] == "error" and not w.kube.deletes
    w.store.before_put = None
    assert w.execute(root, at=21.5)["result"] == "rejected"  # 같은 승인은 소비됨
    w.approve(root, 22)
    assert w.execute(root, at=22.5)["result"] == "executed" and len(w.kube.deletes) == 1


def test_crash_after_action_record_before_delete_is_repaired_without_delete() -> None:
    w, root = ready_pod()
    w.store.seed(action_key(INC, AID), {"incident_id": INC, "action_id": AID, "plan_id": "p", "kind": "pod_delete",
                                         "target": {"pod": POD, "uid": UID, "reason": "OOMKilled"}, "state_key": STATE_KEY,
                                         "occurrence": 0, "approval": {"channel": CH, "thread_ts": root, "ts": "1.1", "user": "U0APPROVER"},
                                         "claimed_at": "2026-12-19T03:20:30.000Z", "status": "executing"})
    r = w.execute(root, at=21)
    assert r["result"] == "retry" and not w.kube.deletes
    r = w.execute(root, at=27)
    # 중단 지점이 요청 전인지 후인지 모르므로 Pod 가 그대로여도 실패로 확정하지 않는다
    assert r["result"] == "uncertain" and not w.kube.deletes
    rec = w.store.json(action_key(INC, AID))
    assert rec["status"] == "uncertain" and rec["repaired"] is True
    assert w.state()["last_action"]["status"] == "uncertain" and w.state()["pending_action"] is None


def test_crash_after_delete_before_record_is_repaired_as_uncertain() -> None:
    w, root = ready_pod()
    w.store.seed(action_key(INC, AID), {"incident_id": INC, "action_id": AID, "plan_id": "p", "kind": "pod_delete",
                                         "target": {"pod": POD, "uid": UID, "reason": "OOMKilled"}, "state_key": STATE_KEY,
                                         "occurrence": 0, "approval": {"channel": CH, "thread_ts": root, "ts": "1.1", "user": "U0APPROVER"},
                                         "claimed_at": "2026-12-19T03:20:30.000Z", "status": "executing"})
    del w.kube.pods[POD]  # 사라졌지만 누가 지웠는지는 모른다
    assert w.execute(root, at=27)["result"] == "uncertain" and not w.kube.deletes
    assert w.state()["last_action"]["status"] == "uncertain"


def test_record_update_failure_after_success_is_repaired_later() -> None:
    w, root = ready_pod()

    def boom(key, kw):
        if key.startswith("actions/INC-") and kw["if_match"]:
            raise Unavailable("put")
    w.store.before_put = boom
    r = w.execute(root, at=21)
    assert r["result"] == "executed" and r["recorded"] is False and len(w.kube.deletes) == 1
    assert w.store.json(action_key(INC, AID))["status"] == "executing"
    assert w.state()["last_action"]["status"] == "executed"  # 상태 쪽은 기록됨
    w.store.before_put = None
    assert w.execute(root, at=22)["result"] == "retry"  # 아직 이전 실행 중일 수 있는 시간
    assert w.execute(root, at=27)["result"] == "executed" and len(w.kube.deletes) == 1  # 상태에 남은 결과로 기록만 맞춤
    assert w.store.json(action_key(INC, AID))["status"] == "executed"


def test_state_update_failure_after_success_is_repaired_on_rerequest() -> None:
    w, root = ready_pod()
    n = {"state_puts": 0}

    def boom(key, kw):
        if key == STATE_KEY:
            n["state_puts"] += 1
            if n["state_puts"] > 1:  # 선점(1번째)은 성공, 결과 기록부터 실패
                raise Conflict("경합")
    w.store.before_put = boom
    r = w.execute(root, at=21)
    assert r["result"] == "executed" and r["recorded"] is False
    assert w.state()["last_action"] is None and w.state()["pending_action"]
    w.store.before_put = None
    assert w.execute(root, at=22)["result"] == "previous" and len(w.kube.deletes) == 1
    st = w.state()
    assert st["last_action"]["status"] == "executed" and st["pending_action"] is None
    assert st["approval_executor"]["inflight"] is None


def test_state_read_failure_before_anything_is_error() -> None:
    w, root = ready_pod()
    w.store.fail_get.add(STATE_KEY)
    assert w.execute(root, at=21)["result"] == "error" and not w.kube.deletes
    assert not w.store.keys("actions/approvals/")


def test_slack_failure_on_result_post_does_not_change_outcome() -> None:
    w, root = ready_pod()
    w.slack.fail_post = True
    assert w.execute(root, at=21)["result"] == "executed"
    assert w.store.json(approval_key(CH, w.store.json(action_key(INC, AID))["approval"]["ts"]))
