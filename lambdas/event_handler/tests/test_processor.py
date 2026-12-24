"""L4 처리 흐름 시험: 정상, 중복·동시, 매칭 실패·후보 여러 개, 이전 발생, 저장 실패, 조사 요약 조회."""

from __future__ import annotations

import threading

import pytest

from conftest import Env
from fakes import STATE_KEY, FakeJournal, client_error, event, incident_state, summary_pages
from ioevent.store import Precondition, Unavailable

KEY2 = "state/open/dev/pg-dev/parking-guardian/backend/crash.json"


def other_state(inc: str = "INC-002", **over):
    st = incident_state(webhook_response_id=None)
    st.update({"incident_id": inc, "prefix": f"incidents/2026/12/{inc}/",
               "key_path": "dev/pg-dev/parking-guardian/backend/crash"})
    st["key"] = dict(st["key"], workload="backend", fault_class="crash")
    st.update(over)
    return st


# ---------- 정상 흐름 ----------

def test_normal_flow_requests_approval_once(env: Env):
    p = env.proc()
    assert p.handle(event("PENDING_START", summary_record_id=None, updated_at="2026-12-19T03:01:00Z"))["result"] == "linked"
    st = env.state()
    assert st["task_id"] == "a1b2c3d4-task" and st["match_method"] == "webhook_id"
    assert st["investigation_event"]["status"] == "pending_start"
    assert st["report"] is None and env.proposer.calls == []

    assert p.handle(event("COMPLETED"))["result"] == "approval_posted"
    st = env.state()
    assert st["investigation_event"] == {"status": "completed", "task_id": "a1b2c3d4-task", "at": "2026-12-19T03:10:00.000Z"}
    summary_key = "incidents/2026/12/INC-001/agent/a1b2c3d4-task/investigation_summary.md"
    assert "OOM" in env.store.objs[summary_key][0].decode()
    assert len(env.proposer.calls) == 1
    key, inc, rid, summary = env.proposer.calls[0]
    assert (key, inc) == (STATE_KEY, "INC-001") and rid == st["report"]["request_id"] and "OOM" in summary
    assert env.slack.texts == []  # 연결된 사건에서 processor 는 직접 게시하지 않는다(게시는 approver.propose)
    assert st["pending_notices"] == []


def test_completed_without_prior_created_links_and_reports(env: Env):
    assert env.proc().handle(event("COMPLETED"))["result"] == "approval_posted"
    assert env.state()["match_method"] == "webhook_id" and len(env.proposer.calls) == 1


def test_resolved_incident_is_passed_to_proposer(env: Env):
    # 해소 여부는 approver.propose 가 현재 상태로 판단해 요청하지 않는다.
    env.store.seed(STATE_KEY, incident_state(status="resolved", resolved_at="2026-12-19T03:05:00.000Z"))
    assert env.proc().handle(event("COMPLETED"))["result"] == "approval_posted"


# ---------- 중복·동시 ----------

def test_duplicate_completed_events_propose_once(env: Env):
    p = env.proc()
    results = [p.handle(event("COMPLETED"))["result"] for _ in range(5)]
    assert results[0] == "approval_posted" and set(results[1:]) == {"report_exists"}
    assert len(env.proposer.calls) == 1


# ---------- 매칭 실패·후보 여러 개·약한 근거 ----------

def test_body_only_match_is_not_linked(env: Env):
    """본문에 INC 가 하나만 나와도 강한 근거가 아니다: 상태를 건드리지 않고 보고만 한다."""
    env.store.seed(STATE_KEY, incident_state(webhook_response_id=None))
    before = env.state()
    r = env.proc().handle(event("COMPLETED"))
    assert r["result"] == "unmatched_posted"
    assert env.state() == before
    assert env.proposer.calls == []
    assert len(env.slack.texts) == 1 and "INC-001(본문 언급)" in env.slack.texts[0]
    rec = env.store.json("unmatched/a1b2c3d4-task.json")
    assert rec["status"] == "posted" and any(c["source"] == "body" for c in rec["candidates"])


def test_time_proximity_is_hint_only(env: Env):
    env.store.seed(STATE_KEY, incident_state(webhook_response_id=None))
    env.journal = FakeJournal(summary_pages(content="원인 요약(사건 번호 없음)"))
    env.proc().handle(event("COMPLETED", created_at="2026-12-19T03:01:00Z"))
    assert env.state()["task_id"] is None and env.proposer.calls == []
    assert "INC-001(시간 근접)" in env.slack.texts[0]


def test_unconfirmed_response_id_is_not_strong(env: Env):
    """응답 ID 후보가 이벤트 task_id 와 다르면(실제 조사 ID 가 아님) 근거로 쓰지 않는다."""
    env.store.seed(STATE_KEY, incident_state(webhook_response_id="webhook-request-77"))
    env.proc().handle(event("COMPLETED"))
    assert env.state()["task_id"] is None and env.proposer.calls == [] and len(env.slack.texts) == 1


def test_multiple_candidates_not_linked(env: Env):
    env.store.seed(KEY2, other_state(webhook_response_id="a1b2c3d4-task"))
    r = env.proc().handle(event("COMPLETED"))
    assert r["result"] == "unmatched_posted"
    assert env.state()["task_id"] is None and env.store.json(KEY2)["task_id"] is None
    assert env.proposer.calls == [] and "여러 개" in env.slack.texts[0]


def test_body_mentions_other_incident_blocks_approval(env: Env):
    env.journal = FakeJournal(summary_pages(content="INC-001 과 INC-007 이 함께 원인으로 보인다"))
    r = env.proc().handle(event("COMPLETED"))
    assert r["result"] == "match_conflict" and env.proposer.calls == []
    st = env.state()
    assert st["report"] is None
    assert [n["kind"] for n in st["pending_notices"]] == ["ops_match_conflict"]
    assert env.slack.texts == []  # INC 가 확정된 사건의 예외는 Collector 가 게시한다


def test_unmatched_not_reported_before_final_event(env: Env):
    env.store.seed(STATE_KEY, incident_state(webhook_response_id=None))
    assert env.proc().handle(event("IN_PROGRESS"))["result"] == "pending_match"
    assert env.slack.texts == [] and "unmatched/a1b2c3d4-task.json" not in env.store.objs


def test_unmatched_posted_once_for_duplicates_and_concurrency(env: Env):
    env.store.seed(STATE_KEY, incident_state(webhook_response_id=None))
    procs = [env.proc() for _ in range(6)]
    gate = threading.Barrier(6)

    def run(p):
        gate.wait()
        p.handle(event("FAILED"))

    ts = [threading.Thread(target=run, args=(p,)) for p in procs]
    [t.start() for t in ts]
    [t.join() for t in ts]
    env.proc().handle(event("FAILED"))
    assert len(env.slack.texts) == 1


def test_unmatched_slack_failure_retried_by_lambda(env: Env):
    env.store.seed(STATE_KEY, incident_state(webhook_response_id=None))
    env.slack.fail = 1
    with pytest.raises(RuntimeError):
        env.proc().handle(event("FAILED"))
    assert env.store.json("unmatched/a1b2c3d4-task.json")["status"] == "failed"
    assert env.proc().handle(event("FAILED"))["result"] == "unmatched_posted"  # Lambda 재시도
    assert len(env.slack.texts) == 1 and env.proposer.calls == []


# ---------- 이전 발생·재발 ----------

def test_late_event_after_key_replaced_by_new_incident(env: Env):
    """INC-001 에 연결됐던 조사의 완료 이벤트가 같은 키가 INC-002 로 바뀐 뒤 도착했다."""
    new = incident_state(webhook_response_id="new-task-2")
    new.update({"incident_id": "INC-002", "prefix": "incidents/2026/12/INC-002/", "previous_incident_id": "INC-001",
                "opened_at": "2026-12-19T05:00:00.000Z"})
    env.store.seed(STATE_KEY, new)
    before = env.state()
    r = env.proc().handle(event("COMPLETED", task_id="old-task-1"))
    assert r["result"] == "unmatched_posted"
    assert env.state() == before and env.proposer.calls == []
    assert "INC-001(본문 언급, 현재 열린 사건 아님)" in env.slack.texts[0]


def test_task_created_before_incident_opened_is_rejected(env: Env):
    r = env.proc().handle(event("COMPLETED", created_at="2026-12-19T02:40:00Z"))
    assert r["result"] == "unmatched_posted" and env.state()["task_id"] is None and env.proposer.calls == []


def test_other_task_already_linked_is_not_overwritten(env: Env):
    env.store.seed(STATE_KEY, incident_state(webhook_response_id="a1b2c3d4-task", task_id="first-task",
                                             match_method="webhook_id"))
    env.proc().handle(event("COMPLETED"))
    assert env.state()["task_id"] == "first-task" and env.proposer.calls == []


def test_reopened_incident_uses_no_previous_investigation(env: Env):
    """30분 안에 재발해 같은 INC 를 다시 쓰면(reopen_count=1) 이전 발생의 조사로 복구를 진행하지 않는다."""
    env.store.seed(STATE_KEY, incident_state(reopen_count=1))
    r = env.proc().handle(event("COMPLETED"))
    assert r["result"] == "occurrence_mismatch" and env.proposer.calls == []
    st = env.state()
    assert st["report"] is None and st["investigation_event"]["status"] == "completed"
    assert [n["kind"] for n in st["pending_notices"]] == ["ops_occurrence_mismatch"]


# ---------- 조사 이벤트 순서·실패 이벤트 ----------

def test_late_in_progress_does_not_regress_completed(env: Env):
    p = env.proc()
    p.handle(event("COMPLETED"))
    p.handle(event("IN_PROGRESS", updated_at="2026-12-19T03:05:00Z"))
    p.handle(event("IN_PROGRESS", updated_at="2026-12-19T03:20:00Z"))  # 시각이 더 늦어도 끝난 상태를 되돌리지 않는다
    assert env.state()["investigation_event"]["status"] == "completed"


@pytest.mark.parametrize("status,kind", [("FAILED", "ops_failed"), ("TIMED_OUT", "ops_timed_out"),
                                         ("CANCELLED", "ops_cancelled"), ("LINKED", "ops_linked"),
                                         ("SKIPPED", "ops_skipped")])
def test_failure_events_add_notice_once(env: Env, status, kind):
    p = env.proc()
    p.handle(event(status))
    st = env.state()
    assert [n["kind"] for n in st["pending_notices"]] == [kind]
    assert st["investigation_event"]["status"] == status.lower() and st["report"] is None
    # Collector 가 게시하고 pending_notices 에서 지운 뒤 같은 이벤트가 다시 와도 다시 추가하지 않는다
    st["pending_notices"] = []
    env.store.seed(STATE_KEY, st)
    p.handle(event(status))
    assert env.state()["pending_notices"] == []
    assert env.proposer.calls == [] and env.slack.texts == []


# ---------- 조사 요약 조회 ----------

def test_summary_found_on_later_page(env: Env):
    env.journal = FakeJournal(summary_pages(page=2, pages=3))
    assert env.proc().handle(event("COMPLETED"))["result"] == "approval_posted"
    assert env.journal.calls[0]["recordType"] == "investigation_summary_md"


@pytest.mark.parametrize("case", ["no_record_id", "no_execution", "not_found", "api_error", "empty"])
def test_summary_unavailable_blocks_approval(env: Env, case):
    kw = {}
    if case == "no_record_id":
        kw["summary_record_id"] = None
    elif case == "no_execution":
        kw["execution_id"] = None
    elif case == "not_found":
        env.journal = FakeJournal(summary_pages(record_id="rec-other", pages=2))
    elif case == "api_error":
        env.journal = FakeJournal(error=client_error("AccessDeniedException", 403))
    elif case == "empty":
        env.journal = FakeJournal(summary_pages(content="   "))
    r = env.proc().handle(event("COMPLETED", **kw))
    assert r["result"] == "summary_unavailable" and env.proposer.calls == []
    st = env.state()
    assert st["report"] is None and [n["kind"] for n in st["pending_notices"]] == ["ops_summary_unavailable"]


# ---------- S3 충돌·저장 실패 ----------

def test_conditional_conflicts_then_success(env: Env):
    left = {"n": 3}

    def before_put(key, kw):
        if key == STATE_KEY and left["n"] > 0:
            left["n"] -= 1
            raise Precondition(key)

    env.store.before_put = before_put
    assert env.proc().handle(event("COMPLETED"))["result"] == "approval_posted"
    assert len(env.proposer.calls) == 1


def test_conflict_exhausted_raises_before_proposal(env: Env):
    def before_put(key, kw):
        if key == STATE_KEY:
            raise Precondition(key)

    env.store.before_put = before_put
    with pytest.raises(Unavailable):
        env.proc().handle(event("COMPLETED"))
    assert env.proposer.calls == []


def test_state_unreadable_raises_and_does_nothing(env: Env):
    env.store.fail_list = True
    with pytest.raises(Unavailable):
        env.proc().handle(event("COMPLETED"))
    assert env.proposer.calls == [] and env.slack.texts == []


def test_summary_save_failure_blocks_approval(env: Env):
    def before_put(key, kw):
        if key.endswith("investigation_summary.md"):
            raise Unavailable(key)

    env.store.before_put = before_put
    r = env.proc().handle(event("COMPLETED"))
    assert r["result"] == "summary_unavailable" and env.proposer.calls == []
    assert env.state()["pending_notices"][0]["kind"] == "ops_summary_unavailable"


# ---------- SSM ----------


    # 이후는 Collector 감시 루프: report=requested 가 30분 넘게 bound 가 아니면 report_timeout (Go TestReportTimeout)


# ---------- 입력 검사 ----------

def test_foreign_agent_space_and_invalid_events_ignored(env: Env):
    before = env.state()
    p = env.proc()
    assert p.handle(event("COMPLETED", agent_space_id="other-space"))["result"] == "foreign_agent_space"
    assert p.handle({"source": "aws.ec2"})["result"] == "invalid"
    assert p.handle(event("COMPLETED", task_id="../state/open/x"))["result"] == "invalid"
    assert p.handle(event("COMPLETED", detail_type="Mitigation Completed"))["result"] == "ignored"
    assert env.state() == before and env.proposer.calls == [] and env.slack.texts == []


def test_state_replaced_between_load_and_update(env: Env):
    """목록을 읽은 직후 Collector 가 같은 키를 새 INC 로 바꿨다(우연히 같은 후보 값이어도): 갱신 직전 다시 확인해 연결하지 않는다."""
    swapped = {"done": False}
    orig_list = env.store.list

    def list_then_swap(prefix):
        keys = orig_list(prefix)
        if not swapped["done"]:
            st = env.state()
            st["incident_id"], st["prefix"], st["previous_incident_id"] = "INC-002", "incidents/2026/12/INC-002/", "INC-001"
            swapped["done"] = True
            env.store.after_get = lambda k: (env.store.seed(STATE_KEY, st), setattr(env.store, "after_get", None))
        return keys

    env.store.list = list_then_swap
    r = env.proc().handle(event("COMPLETED"))
    assert env.state()["incident_id"] == "INC-002"
    assert env.state()["task_id"] is None and env.proposer.calls == [], r
