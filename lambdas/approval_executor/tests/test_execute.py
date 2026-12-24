"""execute: 승인 검증(R2-1, V37 A1~A10·A14, 안전 규칙 거부 사례), 실제 대상 재검증(R3·R4), 1회 실행(R5)."""

from __future__ import annotations

import threading

import pytest

from fakes import (AID, APPROVER, CH, DEPUID, INC, IOBOT, PHRASE, POD, RS, RSUID, STATE_KEY, UID, World,
                   alert, deployment, golden, pod, replicaset)
from approver import actions
from approver.service import action_key, approval_key, index_key


def ok_pod(w: World) -> tuple[str, str]:
    root = w.registered()
    a = w.approve(root, 20)
    return root, a


def assert_nothing_ran(w: World) -> None:
    assert not w.kube.deletes
    assert not w.store.keys("actions/INC-")
    assert w.state()["last_action"] is None


# ---------- 정상 ----------

def test_a14_pod_delete_runs_once_and_records(w: World) -> None:
    root, a = ok_pod(w)
    w.kube.on_delete = lambda: w.clock.at(21.05)  # 삭제 요청 처리에 3초가 걸린다
    r = w.execute(root, at=21)
    assert r["result"] == "executed" and r["recorded"] is True
    assert w.kube.deletes == [(POD, UID)]
    st = w.state()
    la = st["last_action"]
    aid = actions.action_id(INC, {"pod": POD, "uid": UID})
    assert la["action_id"] == aid and la["status"] == "executed" and la["pod_uid"] == UID and la["kind"] == "pod_delete"
    assert la["executed_at"] == "2026-12-19T03:21:00.000Z" and la["occurrence"] == 0
    assert st["pending_action"] is None and st["approval_executor"]["inflight"] is None
    rec = w.store.json(action_key(INC, aid))
    assert rec["status"] == "executed" and rec["approval"]["ts"] == a and rec["approval"]["user"] == APPROVER
    assert w.store.json(approval_key(CH, a))["action_id"] == aid
    assert "[조치 실행 성공]" in w.slack.posts[-1]["text"] and w.slack.posts[-1]["thread_ts"] == root
    assert st["future_field"] == {"kept": True} and st["event_handler"] == {"notice_ids": []}


def test_r4_6_no_other_ready_pod_warns_but_runs(w: World) -> None:
    del w.kube.pods["inference-worker-7d9f8c6b5-zzzzz"]
    root, _ = ok_pod(w)
    assert "준비된 다른 Pod가 없습니다" in w.slack.posts[0]["text"]  # 확인 메시지에도 경고
    r = w.execute(root, at=21)
    assert r["result"] == "executed" and "준비된 다른 Pod가 없습니다" in w.slack.posts[-1]["text"]


# ---------- 승인 메시지(R2-1) ----------

@pytest.mark.parametrize("kw,needle", [
    ({"user": "U0STRANGER"}, "승인자 목록 밖"),  # A8
    ({"user": None, "bot_id": "B0BOT"}, "봇"),  # A8 봇 메시지
    ({"text": "승인 INC-002 " + actions.approval_id(AID)}, "승인 ID"),  # A7 다른 사건 번호
    ({"text": "승인 INC-001 AP-00000000"}, "승인 ID"),  # 다른(이전) 승인 ID
    ({"text": "inference-worker 승인"}, "승인 메시지가 없다"),  # 예전 문구
    ({"text": "승인합니다"}, "승인 메시지가 없다"),
    ({"text": PHRASE + " 부탁"}, "승인 메시지가 없다"),
    ({"edited": {"user": APPROVER, "ts": "1"}}, "수정"),
])
def test_invalid_approval_messages(kw: dict, needle: str) -> None:
    w = World()
    root = w.registered()
    args = {"text": PHRASE, "user": APPROVER, **kw}
    text, user = args.pop("text"), args.pop("user")
    w.slack.add(20, text, user=user, thread_ts=root, **args)
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and needle in r["reason"], r
    assert_nothing_ran(w)
    assert "[승인 거부]" in w.slack.posts[-1]["text"]


def test_no_approval(w: World) -> None:
    root = w.registered()
    assert "없다" in w.execute(root, at=21)["reason"]
    assert_nothing_ran(w)


def test_a9_approval_older_than_window(w: World) -> None:
    root = w.registered()
    w.approve(root, 20)
    r = w.execute(root, at=51)
    assert r["result"] == "rejected" and "유효 시간" in r["reason"]
    assert_nothing_ran(w)


def test_a5_reopen_after_registration_blocks() -> None:
    w = World()
    root, _ = ok_pod(w)
    w.edit_state(lambda s: s.update(reopen_count=1))
    r = w.execute(root, at=21)
    assert r["result"] == "rejected"
    assert_nothing_ran(w)


def test_a6_consumed_approval_cannot_be_reused() -> None:
    w = World()
    root, a = ok_pod(w)
    w.store.seed(approval_key(CH, a), {"action_id": "previous"})
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and "이미 사용한 승인" in r["reason"]
    assert_nothing_ran(w)
    w.approve(root, 21.5)  # 새 승인은 쓸 수 있다
    assert w.execute(root, at=22)["result"] == "executed"


def test_a6_same_thread_after_execution_reports_previous_result(w: World) -> None:
    root, _ = ok_pod(w)
    assert w.execute(root, at=21)["result"] == "executed"
    r = w.execute(root, at=22)
    assert r["result"] == "previous" and r["status"] == "executed"
    assert len(w.kube.deletes) == 1 and "[이미 처리된 조치]" in w.slack.posts[-1]["text"]


def test_a1_approval_in_another_incidents_thread_does_not_run_this_incident() -> None:
    w = World()
    root_a = w.registered()
    other_root = w.slack.add(16, "[복구 승인 요청] INC-002 · relay", bot_id=IOBOT)
    other = golden()
    other.update({"incident_id": "INC-002", "status": "open",
                  "thread": {"owner": "approval", "status": "posted", "channel": CH, "ts": other_root}})
    other_key = "state/open/dev/pg-dev/parking-guardian/relay/crash.json"
    w.store.seed(other_key, other)
    w.store.seed(index_key(CH, other_root), {"incident_id": "INC-002", "state_key": other_key})
    w.approve(other_root, 20)
    r = w.execute(other_root, at=21)
    assert r["result"] == "rejected"
    assert_nothing_ran(w)
    assert w.state()["pending_action"] and w.state()["thread"]["ts"] == root_a


def test_a2_unregistered_thread() -> None:
    w = World()
    w.registered()
    stray = w.slack.add(16, "아무 스레드", user=APPROVER)
    w.approve(stray, 20)
    r = w.execute(stray, at=21)
    assert r["result"] == "rejected" and "등록되지 않은" in r["reason"]
    assert_nothing_ran(w)


def test_a10_resolved_incident() -> None:
    w = World()
    root, _ = ok_pod(w)
    w.edit_state(lambda s: s.update(status="resolved"))
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and "해소" in r["reason"]
    assert_nothing_ran(w)


@pytest.mark.parametrize("alerts,needle", [([], "해소"), ([alert("unprocessed")], "확인할 수 없다"),
                                           ([alert(workload="relay")], "해소"), ([alert(environment="prod")], "해소")])
def test_a10_alert_not_firing_or_unknown(alerts: list, needle: str) -> None:
    w = World()
    root, _ = ok_pod(w)
    w.kube.alert_list = alerts
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and needle in r["reason"]
    assert_nothing_ran(w)


def test_alertmanager_unreachable_means_no_execution(w: World) -> None:
    root, _ = ok_pod(w)
    w.kube.fail_alerts = True
    r = w.execute(root, at=21)
    assert r["result"] == "error"
    assert_nothing_ran(w)


def test_alert_query_uses_incident_key_matchers(w: World) -> None:
    root, _ = ok_pod(w)
    w.execute(root, at=21)
    assert w.kube.alert_queries[-1] == {"incidentops": "true", "fault_class": "oom", "namespace": "parking-guardian",
                                        "workload": "inference-worker"}


# ---------- 등록 메시지가 바뀌거나 없어짐 ----------

def test_plan_message_edited_after_registration() -> None:
    w = World()
    root, _ = ok_pod(w)
    w.slack.msgs[root]["edited"] = {"user": IOBOT, "ts": "1"}
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and "수정" in r["reason"]
    assert_nothing_ran(w)


def test_plan_message_text_changed_without_edited_flag() -> None:
    w = World()
    root, _ = ok_pod(w)
    w.slack.msgs[root]["text"] += "\n추가 문장"
    assert w.execute(root, at=21)["result"] == "rejected"
    assert_nothing_ran(w)


# ---------- R4 재검증 ----------

@pytest.mark.parametrize("change,needle", [
    (lambda k: k.pods.update({POD: pod(uid="99999999-8888-4777-8666-555555555555")}), "UID"),
    (lambda k: k.pods.pop(POD), "Pod 가 없다"),
    (lambda k: k.pods.update({POD: pod(ready=True, reason=None)}), "R4-5"),
    (lambda k: k.pods.update({POD: pod(owner=("Job", "batch-1", RSUID))}), "ReplicaSet 하나가 아니다"),
    (lambda k: k.pods.update({POD: pod(owner=None)}), "ReplicaSet 하나가 아니다"),
    (lambda k: k.pods.update({POD: pod(owner=("ReplicaSet", RS))}), "ReplicaSet 하나가 아니다"),  # 소유자 UID 없음
    (lambda k: k.replicasets.clear(), "ReplicaSet inference-worker-7d9f8c6b5 이 없다"),
    (lambda k: k.replicasets.update({RS: replicaset(uid="99999999-8888-4777-8666-555555555555")}), "Pod 의 소유자 기록과 다르다"),
    (lambda k: k.replicasets.update({RS: replicaset(owner=None)}), "Deployment 에 의해 관리되지 않는다"),
    (lambda k: k.replicasets.update({RS: replicaset(owner=("StatefulSet", "inference-worker", DEPUID))}), "Deployment 에 의해 관리되지 않는다"),
    (lambda k: k.deployments.clear(), "Deployment inference-worker 가 없다"),
    (lambda k: k.deployments.update({"inference-worker": deployment(uid="99999999-8888-4777-8666-555555555555")}), "ReplicaSet 의 소유자 기록과 다르다"),
    (lambda k: k.deployments.update({"inference-worker": deployment(match={"app.kubernetes.io/name": "relay"})}), "selector 와 맞지 않다"),
    (lambda k: k.deployments["inference-worker"]["spec"]["selector"].update(matchExpressions=[{"key": "a", "operator": "Exists"}]), "matchLabels 만"),
    (lambda k: (k.pods.update({POD: pod(owner=("ReplicaSet", "relay-55d7", "99999999-8888-4777-8666-555555555555"), app="relay")}),
                k.replicasets.update({"relay-55d7": replicaset("relay-55d7", "99999999-8888-4777-8666-555555555555", ("Deployment", "relay", DEPUID))}),
                k.deployments.update({"relay": deployment("relay", DEPUID)})), "사건 workload 와 다르다"),
    (lambda k: k.pods.update({POD: pod(namespace="kube-system")}), "R4-1"),
    (lambda k: k.pods.update({POD: pod(deleting=True)}), "삭제 중"),
])
def test_r4_revalidation_failures(change, needle: str) -> None:
    w = World()
    root, _ = ok_pod(w)
    change(w.kube)
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and needle in r["reason"], r
    assert_nothing_ran(w)


@pytest.mark.parametrize("new_pod", [
    pod(ready=True, reason="OOMKilled"),  # 과거 OOMKilled 기록이 있지만 지금은 Ready
    pod(reason=None, last={"terminated": {"reason": "OOMKilled"}}),  # 지금 실행 중(NotReady)이고 과거 기록만 있음
    pod(state={"waiting": {"reason": "ContainerCreating"}}, last={"terminated": {"reason": "OOMKilled"}}),
    pod(reason=None, state={"waiting": {"reason": "ImagePullBackOff"}}),  # 다른 장애 사유
    pod(reason=None, state={"terminated": {"reason": "OOMKilled"}}),  # 막 종료됨: kubelet 이 곧 다시 시작한다
])
def test_pod_not_currently_in_planned_fault_is_not_deleted(new_pod) -> None:
    """과거 종료 기록이나 workload 단위 알림만으로 현재 정상(또는 다른 상태)인 Pod 를 지우지 않는다."""
    w = World()
    root, _ = ok_pod(w)
    w.kube.pods[POD] = new_pod
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and "R4-5" in r["reason"], r
    assert_nothing_ran(w)


@pytest.mark.parametrize("new_pod", [
    pod(),  # 지금 CrashLoopBackOff 대기 + 이전 종료 OOMKilled(반복 중)
])
def test_pod_currently_in_planned_fault_is_deleted(new_pod) -> None:
    w = World()
    root, _ = ok_pod(w)
    w.kube.pods[POD] = new_pod
    assert w.execute(root, at=21)["result"] == "executed"


def test_replicaset_name_does_not_need_hash_convention() -> None:
    """소유 관계는 이름 규칙이 아니라 조회한 객체의 UID 로 판단한다."""
    w = World()
    w.kube.pods[POD] = pod(owner=("ReplicaSet", "custom-rs", RSUID), tmpl="zzz")
    w.kube.replicasets = {"custom-rs": replicaset("custom-rs", RSUID)}
    root, _ = ok_pod(w)
    assert w.execute(root, at=21)["result"] == "executed"


# ---------- R3 재검증 ----------


# ---------- 동시성·승인 뒤 상태 변경 ----------

def test_two_concurrent_requests_execute_once() -> None:
    w = World()
    root, _ = ok_pod(w)
    barrier = threading.Barrier(2, timeout=5)
    calls = {"n": 0}

    def first_two() -> None:  # 두 요청이 모두 첫 검증을 통과한 뒤 선점을 다툰다(실행 직전 재검증 호출은 기다리지 않는다)
        calls["n"] += 1
        if calls["n"] <= 2:
            barrier.wait()
    w.kube.on_alerts = first_two
    results: list[dict] = []
    ts = [threading.Thread(target=lambda: results.append(w.execute(root))) for _ in range(2)]
    w.clock.at(21)
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert sorted(r["result"] for r in results) == ["executed", "rejected"]
    assert len(w.kube.deletes) == 1


def test_plan_replaced_between_verification_and_claim_is_not_executed() -> None:
    w = World()
    root, _ = ok_pod(w)

    def swap() -> None:
        w.kube.on_alerts = None
        w.edit_state(lambda s: s["approval_executor"]["plan"].update(plan_id="0" * 64))
    w.kube.on_alerts = swap
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and "바뀌었다" in r["reason"]
    assert_nothing_ran(w)
    assert w.state()["approval_executor"].get("inflight") is None
    # 선점 단계에서 막혔으므로 승인을 소비하지 않는다(실행 직전 재검증에서 막히면 승인 1회를 잃는다)
    assert not w.store.keys("actions/approvals/") and "실행 직전" not in r["reason"]


def test_incident_resolved_between_verification_and_claim() -> None:
    w = World()
    root, _ = ok_pod(w)

    def resolve() -> None:
        w.kube.on_alerts = None
        w.edit_state(lambda s: s.update(status="resolved"))
    w.kube.on_alerts = resolve
    assert w.execute(root, at=21)["result"] == "rejected"
    assert_nothing_ran(w)


def test_index_missing_is_recovered_from_state(w: World) -> None:
    root, _ = ok_pod(w)
    del w.store.objs[index_key(CH, root)]
    assert w.execute(root, at=21)["result"] == "executed"
    assert w.store.json(index_key(CH, root))["incident_id"] == INC


def test_dangling_index_after_failed_state_write_is_harmless() -> None:
    w = World()
    ts = w.slack.add(15, "아무 메시지", bot_id=IOBOT)
    w.store.seed(index_key(CH, ts), {"incident_id": INC, "state_key": STATE_KEY})  # 색인만 있고 상태는 요청 전
    w.approve(ts, 20)
    r = w.execute(ts, at=21)
    assert r["result"] == "rejected" and "정식 스레드가 아니다" in r["reason"]
    assert_nothing_ran(w)


# ---------- reference_id 로 연결된 사건(2026-12-23 R2): 승인·조치 범위·사건 상태 규칙은 그대로 ----------

def test_reference_id_pod_delete_runs_once() -> None:
    w = World(match_method="reference_id")
    root, _ = ok_pod(w)
    r = w.execute(root, at=21)
    assert r["result"] == "executed" and w.kube.deletes == [(POD, UID)]


def test_reference_id_without_approval_runs_nothing() -> None:
    w = World(match_method="reference_id")
    root = w.registered()
    assert w.execute(root, at=21)["result"] == "rejected"
    assert_nothing_ran(w)


@pytest.mark.parametrize("kw", [{"user": "U0NOTAPPROVER"}, {"text": "승인 INC-009 AP-00000000"}, {"bot_id": "B0BOT"}])
def test_reference_id_invalid_approval_rejected(kw: dict) -> None:
    w = World(match_method="reference_id")
    root = w.registered()
    args = {"text": PHRASE, "user": APPROVER, **kw}
    text, user = args.pop("text"), args.pop("user")
    w.slack.add(20, text, user=user, thread_ts=root, **args)
    assert w.execute(root, at=21)["result"] == "rejected"
    assert_nothing_ran(w)


def test_reference_id_resolved_after_registration_blocks() -> None:
    w = World(match_method="reference_id")
    root = w.registered()
    w.approve(root, 20)
    st = w.state()
    st.update({"status": "resolved", "resolved_at": "2026-12-19T03:20:30.000Z"})
    w.store.seed(STATE_KEY, st)
    assert w.execute(root, at=21)["result"] == "rejected"
    assert_nothing_ran(w)


def test_request_message_deleted() -> None:
    w = World()
    root = w.registered()
    w.approve(root, 20)
    mts = w.state()["pending_action"]["message_ts"]
    del w.slack.msgs[mts]
    assert w.execute(root, at=21)["result"] in ("rejected", "error")
    assert_nothing_ran(w)


def test_request_from_another_bot_is_not_accepted() -> None:
    w = World()
    root, _ = ok_pod(w)
    w.slack.msgs[root]["bot_id"] = "B0OTHER"
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and "IncidentOps" in r["reason"]
    assert_nothing_ran(w)


@pytest.mark.parametrize("change", [
    lambda s: s["pending_action"]["target"].update(pod="inference-worker-7d9f8c6b5-zzzzz"),  # 대상이 바뀌면 action_id 와 다르다
    lambda s: s["pending_action"]["target"].update(reason="NotReady"),
    lambda s: s["pending_action"].update(kind="pr_merge"),
    lambda s: s["key"].update(workload="postgres"),
    lambda s: s["key"].update(fault_class="node-pressure"),
])
def test_tampered_state_target_is_rejected(change) -> None:
    w = World()
    root, _ = ok_pod(w)
    w.edit_state(change)
    assert w.execute(root, at=21)["result"] == "rejected"
    assert not w.kube.deletes


def test_removed_register_op_is_rejected() -> None:
    w = World()
    r = w.svc().handle({"op": "register_report", "channel": CH, "ts": "1800000000.000001"})
    assert r["result"] == "rejected"
    assert_nothing_ran(w)
