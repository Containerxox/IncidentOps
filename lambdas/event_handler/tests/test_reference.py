"""reference_id 매칭 시험(2026-12-23 R1~R4, docs/L4_REFERENCE_MATCHING_PLAN.md).

웹훅 응답에 조사 ID 가 없을 때 GetBacklogTask 의 reference 로만 연결한다. 9개 조건 + 사건 열림 + 응답 ID 충돌 없음을
모두 만족할 때만 연결하고, 하나라도 어긋나거나 조회에 실패하면 승인 요청을 만들지 않는다.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone

import pytest
from botocore.exceptions import EndpointConnectionError, ReadTimeoutError

from conftest import NOW, Env
from fakes import AGENT_SPACE, STATE_KEY, FakeJournal, FakeSlack, MemStore, client_error, event, incident_state, summary_pages
from ioevent.processor import Deps, Processor

TASK = "cccccccc-1111-2222-3333-444444444444"
KEY_PATH = "dev/pg-dev/parking-guardian/inference-worker/oom"
CREATED = "2026-12-19T03:00:31Z"  # Webhook 완료(03:00:30.000Z) 0.24초 뒤와 같은 간격(INC-001 실측)


class Killed(BaseException):
    """Lambda 가 중간에 죽은 것을 흉내 낸다(코드의 except Exception 에 잡히지 않는다)."""


def task(**over):
    t = {"agentSpaceId": AGENT_SPACE, "taskId": TASK, "taskType": "INVESTIGATION", "status": "COMPLETED",
         "title": "[INC-001] oom: parking-guardian/inference-worker (dev/pg-dev)",
         "description": f"INCIDENT_START_TIME: 2026-12-19T03:00:29.900Z\n\nIncident INC-001 key={KEY_PATH} alert=X severity=critical",
         "reference": {"system": "Event Channel", "title": "EventChannel-INC-001", "referenceId": "INC-001",
                       "referenceUrl": "", "associationId": "assoc-1"},
         "primaryTaskId": None, "hasLinkedTasks": False,
         "createdAt": datetime(2026, 12, 19, 3, 0, 31, tzinfo=timezone.utc)}
    for k, v in over.items():
        if k == "reference":
            t["reference"] = dict(t["reference"], **v)
        else:
            t[k] = v
    return t


class FakeBacklog:
    def __init__(self, resp=None, error: BaseException | None = None) -> None:
        self.resp = resp if resp is not None else task()
        self.error = error
        self.calls: list[dict] = []
        self.lock = threading.Lock()

    def get_backlog_task(self, **kw):
        with self.lock:
            self.calls.append(kw)
        if self.error:
            raise self.error
        return {"task": self.resp}


class REnv(Env):
    def __init__(self) -> None:
        super().__init__()
        self.backlog = FakeBacklog()

    def proc(self) -> Processor:
        return Processor(self.cfg, Deps(store=self.store, journal=self.journal, proposer=self.proposer, slack=self.slack,
                                        now=lambda: NOW, sleep=lambda s: None, backlog=self.backlog))


def ref_state(**over):
    """웹훅 응답 ID 가 없는(V2) 실제 형식의 상태."""
    st = incident_state(webhook_response_id=None)
    st.update(over)
    return st


@pytest.fixture
def renv() -> REnv:
    e = REnv()
    e.store.seed(STATE_KEY, ref_state())
    return e


def ev(status="COMPLETED", **kw):
    kw.setdefault("task_id", TASK)
    kw.setdefault("created_at", CREATED)
    return event(status, **kw)


# ---------- 정상 ----------

def test_reference_links_and_requests_approval_once(renv: REnv):
    p = renv.proc()
    assert p.handle(ev("PENDING_START", summary_record_id=None, updated_at="2026-12-19T03:00:32Z"))["result"] == "linked"
    st = renv.state()
    assert st["task_id"] == TASK and st["match_method"] == "reference_id"
    assert renv.backlog.calls == [{"agentSpaceId": AGENT_SPACE, "taskId": TASK}]
    assert p.handle(ev("IN_PROGRESS", summary_record_id=None, updated_at="2026-12-19T03:01:00Z"))["result"] == "linked"
    assert p.handle(ev("COMPLETED"))["result"] == "approval_posted"
    assert len(renv.backlog.calls) == 1  # 연결 뒤에는 다시 조회하지 않는다(linked)
    assert len(renv.proposer.calls) == 1


# ---------- 조건 하나씩 어긋남: 연결·승인 요청 없음 ----------

BAD_TASK = {
    "1-agent-space": dict(agentSpaceId="00000000-0000-0000-0000-000000000000"),
    "1-task-id": dict(taskId="other-task"),
    "1-type": dict(taskType="EVALUATION"),
    "2-primary": dict(primaryTaskId="primary-1"),
    "2-linked": dict(hasLinkedTasks=True),
    "3-system": dict(reference={"system": "Manual"}),
    "3-format": dict(reference={"referenceId": "INC-1"}),
    "3-partial": dict(reference={"referenceId": "INC-001 "}),
    "3-prefix": dict(reference={"referenceId": "xINC-001"}),
    "3-missing": dict(reference={"referenceId": None}),
    "4-title": dict(title="INC-001 oom"),
    "4-title-other": dict(title="[INC-0012] oom"),
    "8-before-webhook": dict(createdAt=datetime(2026, 12, 19, 2, 58, 0, tzinfo=timezone.utc)),
    "8-too-late": dict(createdAt=datetime(2026, 12, 19, 3, 5, 31, tzinfo=timezone.utc)),
    "8-missing": dict(createdAt=None),
    "9-key": dict(description="Incident INC-001 key=dev/pg-dev/parking-guardian/backend/crash"),
    "9-missing": dict(description=""),
}


@pytest.mark.parametrize("case", sorted(BAD_TASK))
def test_each_task_condition_blocks(renv: REnv, case):
    renv.backlog.resp = task(**BAD_TASK[case])
    r = renv.proc().handle(ev("COMPLETED"))
    assert r["result"] == "unmatched_posted", r
    assert renv.proposer.calls == [] and renv.state()["task_id"] is None
    assert renv.state().get("match_method") is None


BAD_STATE = {
    "5-closed": dict(status="resolved", resolved_at="2026-12-19T03:05:00.000Z"),
    "6-response-id-differs": dict(webhook_response_id="something-else"),
    "7-not-sent": dict(investigation={"status": "failed", "finished_at": "2026-12-19T03:00:30.000Z", "http_status": 500, "attempts": 1}),
    "7-retried": dict(investigation={"status": "sent", "finished_at": "2026-12-19T03:00:30.000Z", "http_status": 200, "attempts": 2}),
    "7-http": dict(investigation={"status": "sent", "finished_at": "2026-12-19T03:00:30.000Z", "http_status": 0, "attempts": 1}),
    "8-opened-later": dict(opened_at="2026-12-19T03:10:00.000Z"),
}


@pytest.mark.parametrize("case", sorted(BAD_STATE))
def test_each_state_condition_blocks(renv: REnv, case):
    renv.store.seed(STATE_KEY, ref_state(**BAD_STATE[case]))
    r = renv.proc().handle(ev("COMPLETED"))
    assert r["result"] == "unmatched_posted", r
    assert renv.proposer.calls == [] and renv.state()["task_id"] is None


def test_event_created_at_mismatch_blocks(renv: REnv):
    r = renv.proc().handle(ev("COMPLETED", created_at="2026-12-19T03:04:00Z"))
    assert r["result"] == "unmatched_posted" and renv.proposer.calls == []


def test_other_task_already_linked_is_conflict(renv: REnv):
    renv.store.seed(STATE_KEY, ref_state(task_id="first-task", match_method="reference_id"))
    r = renv.proc().handle(ev("COMPLETED"))
    assert r["result"] == "unmatched_posted" and renv.proposer.calls == []
    assert renv.state()["task_id"] == "first-task"


def test_two_states_same_incident_id_conflict(renv: REnv):
    renv.store.seed("state/open/dev/pg-dev/parking-guardian/backend/crash.json", ref_state())
    r = renv.proc().handle(ev("COMPLETED"))
    assert r["result"] == "unmatched_posted" and renv.proposer.calls == []


def test_previous_incident_after_cooldown_not_linked(renv: REnv):
    """쿨다운 뒤 같은 키가 INC-002 가 됐다. INC-001 조사의 이벤트는 연결되지 않는다."""
    renv.store.seed(STATE_KEY, ref_state(incident_id="INC-002", prefix="incidents/2026/12/INC-002/",
                                         previous_incident_id="INC-001"))
    r = renv.proc().handle(ev("COMPLETED"))
    assert r["result"] == "unmatched_posted" and renv.proposer.calls == []
    assert renv.state()["task_id"] is None


def test_reopened_incident_links_but_no_approval(renv: REnv):
    renv.store.seed(STATE_KEY, ref_state(reopen_count=1))
    r = renv.proc().handle(ev("COMPLETED"))
    assert r["result"] == "occurrence_mismatch" and renv.proposer.calls == []


def test_summary_mentions_other_incident_blocks(renv: REnv):
    renv.journal.pages = summary_pages(content="INC-001 과 INC-007 이 함께 나온다")
    r = renv.proc().handle(ev("COMPLETED"))
    assert r["result"] == "match_conflict" and renv.proposer.calls == []


def test_closed_between_read_and_link(renv: REnv):
    """목록을 읽은 뒤 연결을 쓰기 직전에 사건이 resolved 가 됐다: 최신 상태로 다시 확인해 연결하지 않는다."""
    hit = {"n": 0}

    def before_put(key, kw):
        if key == STATE_KEY and kw["if_match"] and hit["n"] == 0:
            hit["n"] += 1
            renv.store.seed(STATE_KEY, ref_state(status="resolved", resolved_at="2026-12-19T03:05:00.000Z"))

    renv.store.before_put = before_put
    r = renv.proc().handle(ev("COMPLETED"))
    assert hit["n"] == 1 and renv.proposer.calls == []
    assert renv.state()["task_id"] is None, r


def test_webhook_retried_between_read_and_link(renv: REnv):
    hit = {"n": 0}

    def before_put(key, kw):
        if key == STATE_KEY and kw["if_match"] and hit["n"] == 0:
            hit["n"] += 1
            renv.store.seed(STATE_KEY, ref_state(investigation={"status": "sent", "finished_at": "2026-12-19T03:00:30.000Z",
                                                                "http_status": 200, "attempts": 2}))

    renv.store.before_put = before_put
    renv.proc().handle(ev("COMPLETED"))
    assert renv.proposer.calls == [] and renv.state()["task_id"] is None


# ---------- 조회 실패(fail closed) ----------

ERRORS = {
    "access-denied": client_error("AccessDeniedException", 403, "GetBacklogTask"),
    "throttling": client_error("ThrottlingException", 429, "GetBacklogTask"),
    "not-found": client_error("ResourceNotFoundException", 404, "GetBacklogTask"),
    "internal": client_error("InternalServerException", 500, "GetBacklogTask"),
    "connect": EndpointConnectionError(endpoint_url="https://example.invalid"),
    "read-timeout": ReadTimeoutError(endpoint_url="https://example.invalid"),
}


@pytest.mark.parametrize("case", sorted(ERRORS))
def test_lookup_failure_never_requests(renv: REnv, case):
    renv.backlog.error = ERRORS[case]
    r = renv.proc().handle(ev("COMPLETED"))
    assert r["result"] == "unmatched_posted" and renv.proposer.calls == []
    assert "reference 조회 실패" in renv.store.json(f"unmatched/{TASK}.json")["reason"]


def test_lookup_failure_on_progress_then_success_on_completed(renv: REnv):
    """일시 장애: 진행 이벤트에서 조회 실패(알리지 않음) → 다음 상태 이벤트에서 다시 조회해 연결."""
    renv.backlog.error = client_error("ThrottlingException", 429, "GetBacklogTask")
    p = renv.proc()
    assert p.handle(ev("IN_PROGRESS", summary_record_id=None, updated_at="2026-12-19T03:01:00Z"))["result"] == "pending_match"
    assert renv.slack.texts == []
    renv.backlog.error = None
    assert p.handle(ev("COMPLETED"))["result"] == "approval_posted"
    assert len(renv.backlog.calls) == 2 and len(renv.proposer.calls) == 1


def test_no_next_event_leaves_unlinked_for_collector(renv: REnv):
    """다음 상태 이벤트가 오지 않으면 L4 는 아무것도 하지 않는다. task_id 가 비어 있으므로 Collector no_task(10분)가 알린다."""
    renv.backlog.error = client_error("ThrottlingException", 429, "GetBacklogTask")
    assert renv.proc().handle(ev("PENDING_START", summary_record_id=None))["result"] == "pending_match"
    st = renv.state()
    assert st["task_id"] is None and st["investigation"]["status"] == "sent" and st.get("report") is None
    assert renv.proposer.calls == [] and renv.slack.texts == []


def test_no_backlog_client_means_no_reference(renv: REnv):
    renv.backlog = None
    r = renv.proc().handle(ev("COMPLETED"))
    assert r["result"] == "unmatched_posted" and renv.proposer.calls == []


def test_webhook_id_still_takes_priority(renv: REnv):
    """웹훅 응답 ID 가 생기면(Ops Agent 변경) 기존 방법이 먼저다. GetBacklogTask 를 부르지 않는다."""
    renv.store.seed(STATE_KEY, ref_state(webhook_response_id=TASK))
    assert renv.proc().handle(ev("COMPLETED"))["result"] == "approval_posted"
    assert renv.state()["match_method"] == "webhook_id" and renv.backlog.calls == []


# ---------- 중복·순서·동시·중간 종료 ----------

def test_duplicate_events_propose_once(renv: REnv):
    p = renv.proc()
    results = [p.handle(ev("COMPLETED"))["result"] for _ in range(4)]
    assert results[0] == "approval_posted" and set(results[1:]) == {"report_exists"}
    assert len(renv.proposer.calls) == 1 and len(renv.backlog.calls) == 1


def test_out_of_order_completed_then_in_progress(renv: REnv):
    p = renv.proc()
    assert p.handle(ev("COMPLETED", updated_at="2026-12-19T03:10:00Z"))["result"] == "approval_posted"
    assert p.handle(ev("IN_PROGRESS", summary_record_id=None, updated_at="2026-12-19T03:01:00Z"))["result"] == "linked"
    st = renv.state()
    assert st["investigation_event"]["status"] == "completed" and len(renv.proposer.calls) == 1


def test_lambda_killed_after_link_before_report(renv: REnv):
    """연결을 쓴 뒤 요약 조회 중 죽었다 → 재시도는 linked 경로로 이어 가고 승인 요청은 1회."""
    orig = renv.journal.paginate

    def die(**kw):
        raise Killed()

    renv.journal.paginate = die
    with pytest.raises(Killed):
        renv.proc().handle(ev("COMPLETED"))
    assert renv.state()["task_id"] == TASK and renv.state().get("report") is None and renv.proposer.calls == []
    renv.journal.paginate = orig
    assert renv.proc().handle(ev("COMPLETED"))["result"] == "approval_posted"
    assert len(renv.proposer.calls) == 1


# ---------- 조건 하나만 어긋난 경우(다른 조건이 대신 막지 않게 따로 본다) ----------

from ioevent import backlog as backlog_mod  # noqa: E402
from ioevent import events as events_mod  # noqa: E402
from ioevent import matching  # noqa: E402


def _problems(task_over=None, st_over=None, ev_created=CREATED):
    t = backlog_mod.fetch_task(FakeBacklog(task(**(task_over or {}))), AGENT_SPACE, TASK)
    st = ref_state(**(st_over or {}))
    if t["reference_id"] != st["incident_id"] and isinstance(t["reference_id"], str):
        st["incident_id"] = t["reference_id"]  # 번호 자체가 같아도 형식 검사가 막는지 본다
    e = events_mod.parse(event("COMPLETED", task_id=TASK, created_at=ev_created))
    return matching.reference_problems(e, t, st, agent_space_id=AGENT_SPACE, reference_system="Event Channel",
                                       skew_seconds=120, max_delay_seconds=300)


def test_unit_all_conditions_pass():
    assert _problems() == []


@pytest.mark.parametrize("ref", ["INC-1", "INC-001 ", " INC-001", "INC-001x", "INC-0012\n", "inc-001"])
def test_unit_reference_id_must_fully_match(ref):
    probs = _problems(task_over={"reference": {"referenceId": ref}, "title": f"[{ref}] x",
                                 "description": f"Incident {ref} key={KEY_PATH}"})
    assert any(p.startswith("3:") for p in probs), probs


def test_unit_already_linked_other_task():
    assert any(p.startswith("6: 사건에 이미") for p in _problems(st_over={"task_id": "first-task"}))


def test_unit_status_must_be_sent():
    inv = {"status": "pending", "finished_at": "2026-12-19T03:00:30.000Z", "http_status": 200, "attempts": 1}
    assert any(p.startswith("7:") and "sent" in p for p in _problems(st_over={"investigation": inv}))


def test_unit_created_before_webhook():
    c = datetime(2026, 12, 19, 2, 58, 10, tzinfo=timezone.utc)
    probs = _problems(task_over={"createdAt": c}, ev_created="2026-12-19T02:58:10Z")
    assert probs == ["8: 작업이 이번 Webhook 전송보다 먼저 만들어졌다"], probs


def test_unit_created_too_late():
    c = datetime(2026, 12, 19, 3, 5, 31, tzinfo=timezone.utc)
    probs = _problems(task_over={"createdAt": c}, ev_created="2026-12-19T03:05:31Z")
    assert probs == ["8: 작업이 Webhook 전송 뒤 너무 늦게 만들어졌다"], probs


def test_unit_boundary_inside_window():
    c = datetime(2026, 12, 19, 3, 5, 30, tzinfo=timezone.utc)  # 완료 + 300초 정각은 허용
    assert _problems(task_over={"createdAt": c}, ev_created="2026-12-19T03:05:30Z") == []


# ---------- 하한 120초 완화의 경계(2026-12-23 추가 검증) ----------

def test_collector_ambiguous_webhook_is_not_linked(renv: REnv):
    """Collector 는 작업자 중단 뒤 다시 보내지 않고 ambiguous 로 남긴다(pipeline.go). sent 가 아니면 연결하지 않는다."""
    inv = {"status": "ambiguous", "finished_at": "2026-12-19T03:00:30.000Z", "http_status": 0, "attempts": 1}
    renv.store.seed(STATE_KEY, ref_state(investigation=inv))
    assert renv.proc().handle(ev("COMPLETED"))["result"] == "unmatched_posted" and renv.proposer.calls == []


def test_inc_number_reused_after_counter_reset_old_task_rejected(renv: REnv):
    """증거 버킷이 다시 만들어져 INC-001 이 재사용됐다. 옛 INC-001 작업(며칠 전)은 시각 조건으로 막힌다."""
    old = datetime(2026, 12, 10, 3, 0, 31, tzinfo=timezone.utc)
    renv.backlog.resp = task(createdAt=old)
    r = renv.proc().handle(ev("COMPLETED", created_at="2026-12-10T03:00:31Z"))
    assert r["result"] == "unmatched_posted" and renv.proposer.calls == []


def test_task_within_lower_skew_but_other_key_rejected(renv: REnv):
    """하한 여유(120초) 안의 작업이라도 설명의 사건 키가 다르면 연결하지 않는다."""
    c = datetime(2026, 12, 19, 2, 59, 0, tzinfo=timezone.utc)  # 사건 생성 60초 전, 완료 90초 전
    renv.backlog.resp = task(createdAt=c, description="Incident INC-001 key=dev/pg-dev/parking-guardian/backend/crash")
    r = renv.proc().handle(ev("COMPLETED", created_at="2026-12-19T02:59:00Z"))
    assert r["result"] == "unmatched_posted" and renv.proposer.calls == []


def test_second_task_same_reference_conflicts(renv: REnv):
    """같은 INC reference 의 두 번째 작업(사람이 같은 내용으로 Webhook 을 또 보낸 경우 등)은 첫 연결을 덮지 않는다."""
    p = renv.proc()
    assert p.handle(ev("COMPLETED"))["result"] == "approval_posted"
    renv.backlog.resp = task(taskId="second-task")
    r = p.handle(ev("COMPLETED", task_id="second-task"))
    assert r["result"] == "unmatched_posted"
    assert renv.state()["task_id"] == TASK and len(renv.proposer.calls) == 1


# ---------- 종료된 사건: 요약은 보관하고 요청 여부는 approver.propose 가 정한다(SAFETY R2-3 유지) ----------

def test_linked_while_open_then_resolved_still_reports(renv: REnv):
    p = renv.proc()
    assert p.handle(ev("PENDING_START", summary_record_id=None, updated_at="2026-12-19T03:00:32Z"))["result"] == "linked"
    st = renv.state()
    st.update({"status": "resolved", "resolved_at": "2026-12-19T03:05:00.000Z"})
    renv.store.seed(STATE_KEY, st)
    assert p.handle(ev("COMPLETED"))["result"] == "approval_posted"  # processor 는 넘기고 propose 가 판단한다
    assert len(renv.proposer.calls) == 1
