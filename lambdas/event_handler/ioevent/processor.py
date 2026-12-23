"""이벤트 처리 Lambda 본체: 매칭 -> 상태 기록 -> (조건 충족 시) report=requested 선점 -> SSM 1회.

재시도 원칙
- SSM 을 부르기 전 오류(S3 장애 등)는 예외를 던져 Lambda 비동기 재시도를 받는다. 모든 쓰기가 조건부라 다시 실행해도 안전하다.
- SSM 을 부른 뒤에는 어떤 경우에도 예외를 던지지 않는다(재시도가 SSM 을 다시 부를 수 있으므로).
  report 선점 뒤 Lambda 가 죽거나 결과 기록에 실패하면 report=requested 가 남고, Collector 감시 루프(report_timeout)가 알린다.

Kiro 실행 조건(모두 충족, 선점 직전 최신 상태로 다시 확인)
  강한 매칭(webhook_id 또는 reference_id) · Completed · 요약 조회·저장 성공 · 요약에 다른 INC 없음 · reopen_count == 0 · report 없음
  (해소된 사건도 원인 보고는 한다. 복구 실행은 L5 가 status open 이 아니면 거부한다, SAFETY R2-3)
  reference_id 는 **연결하는 순간** 사건이 열려 있어야 한다(종료된 사건에 새 조사를 붙이지 않는다).
reference_id(2026-12-23 R1~R4): 연결 근거가 아예 없을 때만 GetBacklogTask 를 1회 부른다. 조회 실패·조건 불충족은 모두
"연결하지 않음"(fail closed)이며 예외를 던지지 않는다. 미매칭 경로에는 SSM 호출이 없다.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable

from . import backlog, events, journal, kiro, mask, matching, timeutil
from . import state as st_mod
from .config import Config
from .store import Precondition, Store, Unavailable

log = logging.getLogger("ioevent")

# 조사 상태 -> 예외 알림 종류(문구는 Collector pipeline.NoticeText)
STATUS_NOTICE = {
    "failed": "ops_failed",
    "timed_out": "ops_timed_out",
    "cancelled": "ops_cancelled",
    "linked": "ops_linked",
    "skipped": "ops_skipped",
}
# L4 가 추가하는 그 밖의 예외(Collector 에 문구가 없으면 "자동화 예외: <종류> 상세: <detail>" 로 게시된다)
N_SUMMARY = "ops_summary_unavailable"
N_OCCURRENCE = "ops_occurrence_mismatch"
N_CONFLICT = "ops_match_conflict"
N_KIRO_FAILED = "kiro_failed"
N_KIRO_UNCERTAIN = "kiro_uncertain"

UNMATCHED_PREFIX = "unmatched/"


def emit(level: int, msg: str, **fields: Any) -> None:
    """구조화 로그 한 줄(JSON). 값은 모두 마스킹한다."""
    log.log(level, json.dumps({"msg": msg, **mask.value(fields)}, ensure_ascii=False, default=str))


def request_id(incident_id: str, task_id: str) -> str:
    """보고서 요청 ID. 같은 사건·조사면 항상 같다(재전송에도 새 요청이 생기지 않는다)."""
    return "rq-" + hashlib.sha256(f"{incident_id}|{task_id}".encode()).hexdigest()[:16]


@dataclass
class Deps:
    store: Store
    journal: Any  # boto3 devops-agent 클라이언트
    ssm: Any  # boto3 ssm 클라이언트(자동 재시도 끔)
    slack: Any  # .post(text) -> ts
    now: Callable[[], datetime] = timeutil.now
    sleep: Callable[[float], None] = time.sleep
    backlog: Any = None  # boto3 devops-agent 클라이언트(GetBacklogTask, 짧은 시간 제한). 없으면 reference 매칭을 하지 않는다


class Processor:
    def __init__(self, cfg: Config, deps: Deps) -> None:
        self.cfg = cfg
        self.d = deps

    # ---- 입구 ----
    def handle(self, raw: Any) -> dict[str, Any]:
        try:
            ev = events.parse(raw)
        except events.InvalidEvent as e:
            emit(logging.WARNING, "이벤트 형식 오류: 처리하지 않는다", reason=str(e))
            return {"result": "invalid"}
        if ev is None:
            return {"result": "ignored"}
        if ev.agent_space_id != self.cfg.agent_space_id:
            emit(logging.WARNING, "다른 Agent Space 의 이벤트: 처리하지 않는다", task_id=ev.task_id)
            return {"result": "foreign_agent_space"}
        states = st_mod.load_open(self.d.store)  # 오류면 예외(Lambda 재시도)
        m = matching.find(ev, states, self.cfg.clock_skew_seconds)
        if m.kind == matching.NONE and m.reference_allowed:
            m = self._by_reference(ev, states)
        emit(logging.INFO, "매칭 결과", task_id=ev.task_id, status=ev.status, kind=m.kind, incident_id=m.incident_id,
             reason=m.reason)
        if m.kind == matching.STRONG:
            res = self._linked(ev, m)
            if res is not None:
                return res
            m = matching.Match(matching.NONE, reason="갱신 직전 다시 확인한 결과 연결 조건이 바뀌었다")
        return self._unlinked(ev, m, states)

    def _by_reference(self, ev: events.InvestigationEvent, states: list[tuple[str, dict[str, Any]]]) -> matching.Match:
        """연결 근거가 없을 때만. 조회 실패는 연결하지 않는다(다음 상태 이벤트가 다시 조회한다)."""
        try:
            task = backlog.fetch_task(self.d.backlog, ev.agent_space_id, ev.task_id)
        except backlog.BacklogUnavailable as e:
            emit(logging.WARNING, "reference 조회 실패: 연결하지 않는다", task_id=ev.task_id, reason=e.reason)
            return matching.Match(matching.NONE, reason=f"reference 조회 실패({e.reason})")
        return matching.by_reference(ev, task, states, agent_space_id=self.cfg.agent_space_id,
                                     reference_system=self.cfg.reference_system,
                                     skew_seconds=self.cfg.clock_skew_seconds,
                                     max_delay_seconds=self.cfg.reference_max_delay_seconds)

    # ---- 강한 매칭 ----
    def _linked(self, ev: events.InvestigationEvent, m: matching.Match) -> dict[str, Any] | None:
        def link(st: dict[str, Any]) -> bool:
            self._recheck(st, ev, m, allow_unlinked=True)
            changed = False
            if st.get("task_id") in (None, ""):
                st["task_id"], st["match_method"] = ev.task_id, m.method
                changed = True
            changed |= st_mod.update_investigation_event(st, ev)
            kind = STATUS_NOTICE.get(ev.status)
            if kind:
                changed |= st_mod.add_notice(st, f"{kind}-{ev.task_id}", kind, f"task_id={ev.task_id}")
            return changed

        try:
            cur = st_mod.mutate(self.d.store, m.key, link, self.d.sleep)
        except (st_mod.Abort, st_mod.Gone) as e:
            emit(logging.WARNING, "연결 취소", task_id=ev.task_id, reason=str(e))
            return None
        if ev.status != "completed":
            return {"result": "linked", "incident_id": m.incident_id, "status": ev.status}
        return self._report(ev, m, cur)

    def _recheck(self, st: dict[str, Any], ev: events.InvestigationEvent, m: matching.Match,
                 allow_unlinked: bool = False) -> None:
        """최신 상태로 매칭 조건을 다시 확인한다(읽은 뒤 Collector 가 키를 새 INC 로 바꿨을 수 있다)."""
        if st.get("incident_id") != m.incident_id:
            raise st_mod.Abort("사건이 바뀌었다(새 INC)")
        tid = st.get("task_id")
        if tid in (None, ""):
            if not allow_unlinked:
                raise st_mod.Abort("조사가 연결되지 않았다")
            if m.method == matching.METHOD_WEBHOOK_ID:
                if st.get("webhook_response_id") != ev.task_id:
                    raise st_mod.Abort("웹훅 응답 ID 가 더 이상 같지 않다")
            elif m.method == matching.METHOD_REFERENCE_ID:
                # 최신 상태로 reference 조건 전체를 다시 본다(읽은 뒤 사건이 닫히거나 Webhook 이 재시도됐을 수 있다)
                probs = matching.reference_problems(
                    ev, m.task or {}, st, agent_space_id=self.cfg.agent_space_id,
                    reference_system=self.cfg.reference_system, skew_seconds=self.cfg.clock_skew_seconds,
                    max_delay_seconds=self.cfg.reference_max_delay_seconds)
                if probs:
                    raise st_mod.Abort("reference 조건이 더 이상 맞지 않다: " + "; ".join(probs)[:200])
            else:
                raise st_mod.Abort("연결 방법을 알 수 없다")
        elif tid != ev.task_id:
            raise st_mod.Abort("다른 조사가 이미 연결됐다")
        elif st.get("match_method") not in matching.TRUSTED_METHODS:
            raise st_mod.Abort("연결 방법을 신뢰할 수 없다")

    def _notice(self, key: str, m: matching.Match, ev: events.InvestigationEvent, kind: str, detail: str) -> None:
        def add(st: dict[str, Any]) -> bool:
            if st.get("incident_id") != m.incident_id:
                raise st_mod.Abort("사건이 바뀌었다")
            return st_mod.add_notice(st, f"{kind}-{ev.task_id}", kind, detail)

        try:
            st_mod.mutate(self.d.store, key, add, self.d.sleep)
        except (st_mod.Abort, st_mod.Gone) as e:
            emit(logging.WARNING, "알림 추가 취소", kind=kind, reason=str(e))

    # ---- Kiro 보고서 요청 ----
    def _report(self, ev: events.InvestigationEvent, m: matching.Match, cur: dict[str, Any]) -> dict[str, Any]:
        base = {"incident_id": m.incident_id, "status": ev.status}
        if cur.get("report") is not None:
            return {**base, "result": "report_exists"}  # 같은 이벤트 재전송 등: SSM 을 다시 부르지 않는다
        if int(cur.get("reopen_count") or 0) != 0:
            # 같은 INC 의 재발. Collector 는 재발 때 조사를 새로 시작하지 않으므로 이 조사는 이전 발생의 것이다.
            self._notice(m.key, m, ev, N_OCCURRENCE,
                         f"조사 결과가 이전 발생(reopen_count=0)의 것이다. 현재 발생 reopen_count={cur.get('reopen_count')}. "
                         "Kiro 보고와 복구 절차로 연결하지 않았다. 필요하면 새로 조사한다.")
            return {**base, "result": "occurrence_mismatch"}

        try:
            summary = journal.fetch_summary(self.d.journal, ev.agent_space_id, ev.execution_id, ev.summary_record_id)
        except journal.SummaryUnavailable as e:
            self._notice(m.key, m, ev, N_SUMMARY, f"{e.reason}. Kiro 보고를 요청하지 않았다. Ops Agent 콘솔에서 조사 결과를 확인한다.")
            return {**base, "result": "summary_unavailable"}

        others = [i for i in matching.incidents_in(summary) if i != m.incident_id]
        if others:
            self._notice(m.key, m, ev, N_CONFLICT,
                         f"조사 요약에 다른 사건 번호가 있다({', '.join(others)}). 연결이 불확실하므로 Kiro 보고를 요청하지 않았다.")
            return {**base, "result": "match_conflict"}

        try:
            summary_key = f"{st_mod.prefix_of(cur)}agent/{ev.task_id}/investigation_summary.md"
            self.d.store.put(summary_key, mask.cut(summary, self.cfg.summary_max_chars).encode("utf-8"),
                             content_type="text/markdown; charset=utf-8")
        except (Unavailable, Precondition, ValueError) as e:
            self._notice(m.key, m, ev, N_SUMMARY, f"조사 요약 저장 실패({type(e).__name__}). Kiro 보고를 요청하지 않았다.")
            return {**base, "result": "summary_unavailable"}

        rid = request_id(m.incident_id, ev.task_id)
        now = self.d.now()
        won = False

        def claim(st: dict[str, Any]) -> bool:
            nonlocal won
            won = False
            self._recheck(st, ev, m)
            if st.get("report") is not None:
                return False
            if int(st.get("reopen_count") or 0) != 0:
                raise st_mod.Abort("선점 직전 재발했다")
            ie = st.get("investigation_event") or {}
            if ie.get("task_id") != ev.task_id or ie.get("status") != "completed":
                raise st_mod.Abort("조사 완료 기록이 없다")
            st["report"] = {"status": "requested", "request_id": rid, "requested_at": timeutil.iso(now),
                            "occurrence": 0, "bound_at": None}
            st_mod.l4(st)["kiro_request"] = {"request_id": rid, "state": "sending", "task_id": ev.task_id,
                                              "summary_key": summary_key, "requested_at": timeutil.iso(now)}
            won = True
            return True

        try:
            st_mod.mutate(self.d.store, m.key, claim, self.d.sleep)
        except st_mod.Abort as e:
            if "재발" in e.reason:
                self._notice(m.key, m, ev, N_OCCURRENCE, "선점 직전 같은 사건이 재발했다. Kiro 보고와 복구 절차로 연결하지 않았다.")
            emit(logging.WARNING, "보고서 요청 취소", incident_id=m.incident_id, reason=e.reason)
            return {**base, "result": "aborted"}
        except st_mod.Gone:
            return {**base, "result": "aborted"}
        if not won:
            return {**base, "result": "report_exists"}

        # ---- 여기부터 예외를 던지지 않는다 ----
        try:
            res = kiro.send(self.d.ssm, instance_id=self.cfg.kiro_instance_id, document=self.cfg.ssm_document,
                            document_version=self.cfg.ssm_document_version,
                            timeout_seconds=self.cfg.ssm_timeout_seconds,
                            parameters={"IncidentId": [m.incident_id], "StateKey": [m.key], "RequestId": [rid],
                                        "TaskId": [ev.task_id], "SummaryKey": [summary_key]},
                            comment=f"IncidentOps {m.incident_id} report", sleep=self.d.sleep)
        except Exception as e:  # noqa: BLE001 - send 는 예외를 내지 않지만 마지막 방어
            res = kiro.Result(kiro.UNCERTAIN, 1, code=type(e).__name__)
        emit(logging.INFO, "Kiro 실행 요청 결과", incident_id=m.incident_id, outcome=res.outcome, attempts=res.attempts,
             code=res.code)
        self._record_send(m, ev, rid, res)
        return {**base, "result": "kiro_" + res.outcome}

    def _record_send(self, m: matching.Match, ev: events.InvestigationEvent, rid: str, res: kiro.Result) -> None:
        now = timeutil.iso(self.d.now())

        def rec(st: dict[str, Any]) -> bool:
            kr = st_mod.l4(st).get("kiro_request")
            if not isinstance(kr, dict) or kr.get("request_id") != rid:
                return False
            kr.update({"state": res.outcome, "attempts": res.attempts, "finished_at": now})
            if res.command_id:
                kr["command_id"] = res.command_id
            if res.code:
                kr["code"] = res.code
            rep = st.get("report")
            if res.outcome == kiro.FAILED:
                if isinstance(rep, dict) and rep.get("request_id") == rid and rep.get("status") == "requested":
                    rep["status"] = "failed"  # 실행되지 않은 것이 확실하다: report_timeout 과 중복 보고하지 않는다
                st_mod.add_notice(st, f"{N_KIRO_FAILED}-{rid}", N_KIRO_FAILED, f"SendCommand 실패({res.code})")
            elif res.outcome == kiro.UNCERTAIN:
                # report 는 requested 로 둔다: Kiro 가 실제로 실행됐으면 L5 가 bound 로, 아니면 Collector 가 report_timeout 으로 알린다
                st_mod.add_notice(st, f"{N_KIRO_UNCERTAIN}-{rid}", N_KIRO_UNCERTAIN,
                                  f"SendCommand 결과 불확실({res.code}). 중복 실행을 막기 위해 다시 보내지 않았다.")
            return True

        try:
            st_mod.mutate(self.d.store, m.key, rec, self.d.sleep)
        except Exception as e:  # noqa: BLE001 - 기록 실패는 Collector report_timeout 이 대신 잡는다
            emit(logging.ERROR, "Kiro 요청 결과 기록 실패(다시 보내지 않는다)", incident_id=m.incident_id,
                 outcome=res.outcome, err=mask.err(e))

    # ---- 연결할 수 없는 조사 ----
    def _unlinked(self, ev: events.InvestigationEvent, m: matching.Match,
                  states: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
        if not ev.final:
            # 이후 이벤트(Completed 등)에서 판단한다. 아직 Slack 에 알리지 않는다.
            return {"result": "pending_match", "reason": m.reason}
        summary: str | None = None
        if ev.status == "completed":
            try:
                summary = journal.fetch_summary(self.d.journal, ev.agent_space_id, ev.execution_id, ev.summary_record_id)
            except journal.SummaryUnavailable as e:
                emit(logging.WARNING, "미매칭 조사의 요약 조회 실패", task_id=ev.task_id, reason=e.reason)
        cands = m.candidates + matching.hints(ev, states, summary, self.cfg.hint_window_seconds)
        key = f"{UNMATCHED_PREFIX}{ev.task_id}.json"
        summary_key = ""
        if summary:
            summary_key = f"{UNMATCHED_PREFIX}{ev.task_id}/investigation_summary.md"
            self.d.store.put(summary_key, mask.cut(summary, self.cfg.summary_max_chars).encode("utf-8"),
                             content_type="text/markdown; charset=utf-8")
        now = self.d.now()
        rec = {"schema": 1, "task_id": ev.task_id, "event_status": ev.status, "detail_type": ev.detail_type,
               "reason": m.reason, "candidates": cands, "summary_key": summary_key,
               "status": "claimed", "claimed_at": timeutil.iso(now)}
        etag = self._claim_unmatched(key, rec, now)
        if etag is None:
            return {"result": "unmatched_duplicate", "reason": m.reason}
        try:
            ts = self.d.slack.post(self._unmatched_text(ev, m.reason, cands, key))
        except Exception as e:
            rec.update({"status": "failed", "error": mask.err(e)})
            try:
                self.d.store.put(key, st_mod.encode(rec), if_match=etag)
            except (Precondition, Unavailable):
                pass
            raise  # 게시 전 실패: Lambda 재시도가 failed 기록을 넘겨받아 다시 게시한다(Kiro 와 무관)
        rec.update({"status": "posted", "slack_ts": ts, "posted_at": timeutil.iso(self.d.now())})
        try:
            self.d.store.put(key, st_mod.encode(rec), if_match=etag)
        except (Precondition, Unavailable) as e:
            emit(logging.WARNING, "미매칭 게시 기록 실패", task_id=ev.task_id, err=mask.err(e))
        return {"result": "unmatched_posted", "reason": m.reason}

    def _claim_unmatched(self, key: str, rec: dict[str, Any], now: datetime) -> str | None:
        """게시 선점. 처음 만든 작업자, 또는 실패·만료된 선점을 넘겨받은 작업자만 ETag 를 받는다."""
        try:
            return self.d.store.put(key, st_mod.encode(rec), if_none_match=True)
        except Precondition:
            pass
        obj = self.d.store.get(key)
        if obj is None:
            return None
        old = json.loads(obj[0].decode("utf-8"))
        claimed = timeutil.parse(old.get("claimed_at"))
        stale = claimed is None or now - claimed > timedelta(seconds=self.cfg.unmatched_claim_seconds)
        if old.get("status") == "posted" or (old.get("status") == "claimed" and not stale):
            return None
        try:
            return self.d.store.put(key, st_mod.encode(rec), if_match=obj[1])
        except Precondition:
            return None

    @staticmethod
    def _unmatched_text(ev: events.InvestigationEvent, reason: str, cands: list[dict[str, Any]], key: str) -> str:
        src = {"body": "본문 언급", "time": "시간 근접", "task_id": "기존 연결", "webhook_id": "웹훅 응답 ID",
               "reference": "작업 reference"}
        seen, parts = set(), []
        for c in cands:
            label = f"{c.get('incident_id')}({src.get(str(c.get('source')), c.get('source'))}"
            label += ", 현재 열린 사건 아님)" if c.get("current") is False else ")"
            if label not in seen:
                seen.add(label)
                parts.append(label)
        lines = [
            "[IncidentOps] 사건에 연결할 수 없는 Ops Agent 조사 결과",
            f"- 조사: task_id={ev.task_id}, 상태={ev.status}",
            f"- 사유: {reason}",
            f"- 후보(미확정): {', '.join(parts) if parts else '없음'}",
            f"- 기록: {key}",
            "Kiro 보고와 자동 복구는 진행하지 않았다. 사람이 조사 결과를 확인하고 사건과 연결한다.",
        ]
        return mask.text("\n".join(lines))
