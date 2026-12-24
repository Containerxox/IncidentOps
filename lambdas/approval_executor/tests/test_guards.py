"""T6 변이 시험에서 빠져 있던 안전 조건을 하나씩 직접 확인한다."""

from __future__ import annotations

from datetime import timedelta

import pytest

from approver import actions, config, rules
from approver.propose import MAX_EVIDENCE_BYTES, MAX_EVIDENCE_FILES
from approver.service import Reject, index_key
from fakes import (APPROVER, CH, EVIDENCE, INC, PHRASE, POD, STATE_KEY, SUMMARY, T0, UID, UID2, World, deployment, pod,
                   replicaset, ts_of)

OTHER = "inference-worker-7d9f8c6b5-zzzzz"


def refused(w: World, root: str, needle: str) -> None:
    w.approve(root, 20)
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and needle in r["reason"], r
    assert w.kube.deletes == []


# ---------- 식별자 ----------
def test_ids_depend_on_every_part() -> None:
    t = {"pod": "p", "uid": "u1"}
    assert actions.action_id("INC-001", t) != actions.action_id("INC-001", {**t, "uid": "u2"})
    assert actions.action_id("INC-001", t) != actions.action_id("INC-002", t)
    assert actions.plan_id("a", "1.1", "sha1", 0) != actions.plan_id("a", "1.1", "sha2", 0)


# ---------- L5: 상태가 잘못 기록됐거나 바뀐 경우 ----------
def test_report_of_an_older_occurrence_is_refused(w: World) -> None:
    root = w.registered()
    w.edit_state(lambda s: s["report"].update(occurrence=1))
    refused(w, root, "현재 발생")


def test_pending_action_of_an_older_occurrence_is_refused(w: World) -> None:
    root = w.registered()
    w.edit_state(lambda s: s["pending_action"].update(occurrence=1))
    refused(w, root, "occurrence 불일치")


def test_plan_record_must_match_pending_action(w: World) -> None:
    root = w.registered()
    w.edit_state(lambda s: s["approval_executor"]["plan"].update(action_id="0" * 64))
    refused(w, root, "승인 요청 기록이 맞지 않는다")


def test_swapped_target_does_not_match_the_approved_action(w: World) -> None:
    root = w.registered()
    w.kube.pods[OTHER] = pod(OTHER, UID2)
    w.edit_state(lambda s: s["pending_action"]["target"].update(pod=OTHER, uid=UID2))
    refused(w, root, "조치 식별자")


def test_match_lost_after_approval_check_stops_before_delete(w: World) -> None:
    root = w.registered()
    w.approve(root, 20)
    w.slack.on_read = lambda: w.edit_state(lambda s: s.update(match_method="body"))
    r = w.execute(root, at=21)
    assert r["result"] == "rejected" and w.kube.deletes == [], r


@pytest.mark.parametrize("event", [{"op": "register"}, {"op": None}])
def test_only_execute_is_accepted(w: World, event: dict) -> None:
    root = w.registered()
    w.approve(root, 20)
    w.clock.at(21)
    r = w.svc().handle({**event, "channel": CH, "thread_ts": root})
    assert r["result"] == "rejected" and "형식" in r["reason"] and w.kube.deletes == []


def test_other_channel_is_refused_before_any_lookup(w: World) -> None:
    root = w.registered()
    posts = len(w.slack.posts)
    r = w.svc().handle({"op": "execute", "channel": "C0OTHER", "thread_ts": root})
    assert r["reason"] == "사건 채널이 아니다" and len(w.slack.posts) == posts


def test_approval_written_before_the_request_is_ignored() -> None:
    w = World()
    root = w.slack.add(1, "[IncidentOps] 자동화 예외", bot_id="B0COLLECTOR")
    w.edit_state(lambda s: s.update(thread={"owner": "collector", "status": "posted", "channel": CH, "ts": root,
                                            "claimed_at": None, "posted_at": None}))
    w.slack.add(14, PHRASE, user=APPROVER, thread_ts=root)
    assert w.propose(at=15.5).outcome == "posted"
    r = w.execute(root, at=16)
    assert r["result"] == "rejected" and "앞선다" in r["reason"] and w.kube.deletes == [], r


def test_index_of_another_incident_is_not_overwritten(w: World) -> None:
    w.store.seed(index_key(CH, "1.000001"), {"incident_id": "INC-999", "state_key": STATE_KEY})
    with pytest.raises(Reject, match="다른 사건"):
        w.svc()._ensure_index(CH, "1.000001", INC, STATE_KEY)


# ---------- 규칙 ----------
def test_not_ready_requires_every_container_running() -> None:
    assert rules.current_fault(pod(reason=None), "NotReady")
    assert not rules.current_fault(pod(reason=None, state={"waiting": {"reason": "ContainerCreating"}}), "NotReady")


def test_partly_updated_deployment_is_left_alone() -> None:
    dep = deployment()
    dep["status"]["updatedReplicas"] = 1
    assert any("R4-7" in x for x in rules.self_recovery(pod(), dep, "OOMKilled", T0))


# ---------- L4 승인 요청 ----------
def skipped(w: World, needle: str, reported: bool = True, **kw) -> None:
    r = w.propose(**kw)
    assert r.outcome == "skipped" and needle in r.reason, r
    assert w.kube.deletes == [] and w.state()["pending_action"] is None
    assert len(w.slack.posts) == int(reported)  # 다른 처리가 선점했거나 채널이 다르면 게시하지 않는다
    assert all("자동 복구 대상 아님" in p["text"] and "승인 INC-" not in p["text"] for p in w.slack.posts)


def test_workload_outside_the_allow_list_is_skipped() -> None:
    w = World(key={"environment": "dev", "cluster": "pg-dev", "namespace": "parking-guardian",
                   "workload": "web-cache", "fault_class": "oom"})
    skipped(w, "허용하지 않는 workload", summary=SUMMARY.replace("workload=inference-worker", "workload=web-cache"))


def test_report_written_during_checks_is_not_duplicated(w: World) -> None:
    w.kube.on_alerts = lambda: w.edit_state(lambda s: s.update(report={"status": "requested", "request_id": "other"}))
    skipped(w, "이미 처리한 사건", reported=False)


def test_too_many_evidence_files_block_request(w: World) -> None:
    for i in range(MAX_EVIDENCE_FILES):
        w.store.seed(f"{EVIDENCE}.{i}", b"ok\n")
    skipped(w, f"{MAX_EVIDENCE_FILES + 1}개")


def test_oversized_evidence_blocks_request(w: World) -> None:
    w.store.seed(EVIDENCE, b"a" * (MAX_EVIDENCE_BYTES + 1))
    skipped(w, "너무 크다")


def test_secret_path_in_evidence_blocks_request(w: World) -> None:
    w.store.seed(EVIDENCE, b"GET http://169.254.169.254/latest/meta-data/\n")
    skipped(w, "secret_path")


def test_faulty_pod_of_another_deployment_is_not_mentioned(w: World) -> None:
    w.kube.pods[POD] = pod(ready=True, reason=None)
    w.kube.pods["x"] = pod("x", UID2, owner=("ReplicaSet", "x-rs", "rs-x"))
    w.kube.replicasets["x-rs"] = replicaset("x-rs", "rs-x", ("Deployment", "backend", "dep-x"))
    w.kube.deployments["backend"] = deployment("backend", "dep-x", {"app.kubernetes.io/name": "inference-worker"})
    skipped(w, "상태인 Pod 가 없다")


def test_pod_being_deleted_is_not_a_candidate(w: World) -> None:
    w.kube.pods[POD] = pod(deleting=True)
    skipped(w, "상태인 Pod 가 없다")


def test_thread_in_another_channel_is_not_used(w: World) -> None:
    w.edit_state(lambda s: s.update(thread={"owner": "collector", "status": "posted", "channel": "C0OTHER", "ts": "1.000001"}))
    skipped(w, "승인 채널", reported=False)


def test_hash_is_taken_from_the_message_slack_stored(w: World) -> None:
    post = w.slack.post

    def rewritten(channel: str, thread_ts: str, text: str) -> str:
        ts = post(channel, thread_ts, text)
        w.slack.msgs[ts]["text"] = text + "\n(Slack 이 바꾼 표현)"
        w.slack.post = post
        return ts

    w.slack.post = rewritten
    root = w.registered()
    w.approve(root, 20)
    assert w.execute(root, at=21)["result"] == "executed"


def test_failure_notice_is_added_when_state_has_no_list(w: World) -> None:
    w.edit_state(lambda s: s.pop("pending_notices", None))
    w.slack.fail_post = True
    assert w.propose().outcome == "failed"
    assert [n["kind"] for n in w.state()["pending_notices"]] == ["approval_request_failed"]


def test_request_text_is_masked() -> None:
    w = World(task_id="task-123456789012",
              investigation_event={"status": "completed", "task_id": "task-123456789012", "at": "2026-12-19T03:08:00.000Z"})
    assert w.propose().outcome == "posted"
    assert "123456789012" not in w.slack.posts[0]["text"]


def test_bot_id_setting_format_is_checked() -> None:
    with pytest.raises(config.ConfigError):
        config.ProposeConfig.from_env({"IO_SLACK_CHANNEL": "C0INCIDENT", "IO_APPROVAL_BOT_ID": "bad id"})
