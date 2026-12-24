"""실행 직전 재검증(승인 소비·선점 뒤), 병합 직전 재확인, Alertmanager startsAt 대조."""

from __future__ import annotations

from typing import Any, Callable

import pytest

from fakes import ALERT_STARTS, CH, INC, POD, RS, World, alert, pod
from approver import http
from approver.service import action_key, approval_key


def ready() -> tuple[World, str, str]:
    w = World()
    root = w.registered()
    a = w.approve(root, 20)
    return w, root, a


def after_consume(w: World, fn: Callable[[], None]) -> None:
    """승인 소비 기록(actions/approvals/)을 쓰는 순간 fn 을 실행한다(첫 검증·선점은 이미 지난 시점)."""
    done = {"x": False}

    def hook(key: str, kw: dict[str, Any]) -> None:
        if key.startswith("actions/approvals/") and not done["x"]:
            done["x"] = True
            fn()
    w.store.before_put = hook


def assert_not_executed_and_consumed(w: World, approval_ts: str) -> None:
    assert not w.kube.deletes
    assert not w.store.keys("actions/INC-")  # 실행 기록 없음 -> 새 승인으로 다시 시도할 수 있다
    assert w.store.get(approval_key(CH, approval_ts)) is not None  # 사용한 승인은 다시 쓰지 않는다
    st = w.state()
    assert st["approval_executor"]["inflight"] is None and st["last_action"] is None


# ---------- 실행 직전 재검증(Pod) ----------

@pytest.mark.parametrize("change,needle", [
    (lambda w: w.edit_state(lambda s: s["approval_executor"]["plan"].update(plan_id="0" * 64)), "조치안이 바뀌었다"),
    (lambda w: w.edit_state(lambda s: s.update(reopen_count=1)), "바뀌었다"),
    (lambda w: w.edit_state(lambda s: s.update(status="resolved")), "해소"),
    (lambda w: w.edit_state(lambda s: s["approval_executor"]["inflight"].update(claimed_at="2026-12-19T03:20:59.000Z")),
     "선점이 이 요청의 것이 아니다"),
    (lambda w: w.kube.pods.update({POD: pod(ready=True, reason=None)}), "R4-5"),
    (lambda w: w.kube.replicasets.clear(), "R4-3"),
    (lambda w: setattr(w.kube, "alert_list", []), "R2-3"),
    (lambda w: setattr(w.kube, "alert_list", [alert(state="unprocessed")]), "R2-3"),
    (lambda w: setattr(w.kube, "fail_alerts", True), "확인 조회 실패"),
    (lambda w: setattr(w.slack, "fail_read", True), "확인 조회 실패"),
])
def test_change_after_claim_and_consume_blocks_execution(change, needle: str) -> None:
    w, root, a = ready()
    after_consume(w, lambda: change(w))
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and "실행 직전 재검증 실패" in r["reason"] and needle in r["reason"], r
    assert_not_executed_and_consumed(w, a)
    assert "새 메시지로" in w.slack.posts[-1]["text"]


def test_approval_edited_after_consume_blocks_execution() -> None:
    w, root, a = ready()
    after_consume(w, lambda: w.slack.msgs[a].update(edited={"user": "U0APPROVER", "ts": a}))
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and "수정" in r["reason"]
    assert_not_executed_and_consumed(w, a)


def test_approval_deleted_after_consume_blocks_execution() -> None:
    w, root, a = ready()
    w.approve(root, 20.5, user="U0SECOND")  # 다른 유효 승인이 남아 있어도 사용한 승인이 사라졌으면 실행하지 않는다
    after_consume(w, lambda: w.slack.msgs.pop(a))
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and "사용한 승인 메시지가 수정·삭제" in r["reason"]
    assert_not_executed_and_consumed(w, a)


def test_after_preflight_failure_a_new_approval_can_execute_once() -> None:
    w, root, a = ready()
    after_consume(w, lambda: setattr(w.kube, "fail_alerts", True))
    assert w.execute(root, at=21)["result"] == "rejected"
    w.kube.fail_alerts = False
    w.store.before_put = None
    assert w.execute(root, at=21.5)["result"] == "rejected"  # 같은 승인은 다시 쓰지 않는다
    w.approve(root, 22)
    assert w.execute(root, at=22.5)["result"] == "executed" and len(w.kube.deletes) == 1


# ---------- 실행 직전 재검증(PR) ----------


# ---------- 병합 직전 재확인(승인 상태 기록 뒤) ----------


# ---------- Alertmanager startsAt 과 사건의 현재 발생 ----------


def test_new_firing_after_approval_blocks_execution() -> None:
    w, root, _ = ready()
    w.kube.alert_list = [alert()]
    w.kube.alert_list[0]["startsAt"] = "2026-12-19T03:19:00Z"  # 해소 뒤 다시 발생(Collector 미반영)
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and "startsAt" in r["reason"]
    assert not w.kube.deletes


def test_nanosecond_alertmanager_time_matches_millisecond_state() -> None:
    assert ALERT_STARTS.endswith("456789Z")
    w, root, _ = ready()
    assert w.execute(root, at=21)["result"] == "executed"


def test_one_current_alert_among_stale_ones_is_enough() -> None:
    w, root, _ = ready()
    old = alert()
    old.update(fingerprint="fp-old", startsAt="2026-12-18T00:00:00Z")
    w.kube.alert_list = [old, alert()]
    assert w.execute(root, at=21)["result"] == "executed"
