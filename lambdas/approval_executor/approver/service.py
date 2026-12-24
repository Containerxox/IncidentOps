"""승인 실행 Lambda(L5) 처리: op=execute 하나.

입력은 승인 수신기가 보낸 Slack 채널과 스레드 ts 뿐이다. 그 밖의 값은 받지 않고, Slack·S3·EKS·Alertmanager 를 직접 다시 읽어 판단한다.
승인 요청(대상 선정과 조건 확인, Slack 게시)은 L4 가 하고, 여기서는 실행 직전에 같은 규칙으로 다시 검증한다.

색인 -> 상태(R1, 발생 번호) -> 이전 실행 기록(R5) -> 스레드 다시 읽기(승인 요청 메시지 그대로인지, R2-1 승인)
-> 실제 대상 재검증(R3/R4, firing, 자체 복구 중이 아닌지) -> 상태 선점(inflight, If-Match) -> 승인 소비(If-None-Match)
-> 실행 직전 재검증(S3 상태·선점, Slack 승인, 실제 대상) -> 실행 기록 생성(If-None-Match)
-> Pod 삭제(UID 조건부) -> 기록(실행 기록 If-Match, 상태 last_action) -> 스레드에 결과 보고
결과 분류: executed(Lambda 의 요청이 성공한 것을 확인) / failed(실행하지 않았거나 거부된 것을 확인) /
  external(Lambda 가 바꾸기 전에 대상이 외부에서 바뀜) / uncertain(결과를 확정하지 못함).
결과를 모르는 실행(시간 초과 등)은 다시 보내지 않는다. 읽기 조회는 한 번 보고 결과를 확정하지 않는다(아직 바뀌지 않았어도 실패로 보지 않는다).
확정할 수 없으면 uncertain 으로 남기고 사람에게 알린다(Collector 는 uncertain 을 자동 확인하지 않는다).
감사 기록(audit.py): 실행 기록에는 계획(planned_calls)과 실제로 시도한 변경 요청(api_calls)을 나눠 적는다.
  실행하지 않고 끝난 execute 요청은 actions/attempts/<사건>/ 에 사유와 반복 횟수를 남긴다(실행 기록과 섞이지 않는다).
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from . import actions, audit, config, http, mask, report, rules, slack, timeutil
from .audit import Trace
from .kube import KubeError, delete_call
from .live import index_body, index_key, verify_pod
from .slack import SlackError, ts_key
from .state import Abort, Conflict, Gone, decode, encode, l5, load_open, mutate, obj
from .store import Precondition, Store, Unavailable

log = logging.getLogger("approver")

_TS = re.compile(r"^[0-9]{9,11}\.[0-9]{6}$")
_INC = re.compile(r"^INC-[0-9]{3,}$")


class Reject(Exception):
    """요청을 거부한다(아무것도 실행하지 않았다)."""

    def __init__(self, reason: str, *, post_to: str | None = None, retry: bool = False, code: str = "approval_rejected") -> None:
        super().__init__(reason)
        self.reason = reason
        self.code = code  # 감사 기록의 사유 종류: approval_rejected | plan_changed | state_changed | target_changed | check_unavailable
        self.post_to = post_to  # 거부 사유를 게시할 스레드 ts(None 이면 게시하지 않는다)
        self.retry = retry
        self.incident_id = ""  # 거부 답글 제목에 쓴다


@dataclass
class Deps:
    store: Store
    slack: Any  # slack.Client
    kube: Any  # kube.Client
    now: Callable[[], datetime] = timeutil.now
    sleep: Callable[[float], None] = time.sleep


@dataclass
class Outcome:
    status: str  # executed | failed | external | uncertain
    detail: str
    code: str  # ok | not_sent | api_rejected | target_replaced | unknown
    pod_uid: str = ""
    warnings: list[str] = field(default_factory=list)


def ts_time(ts: str) -> datetime:
    return datetime.fromtimestamp(int(ts.split(".")[0]), tz=timezone.utc)


def action_key(inc: str, aid: str) -> str:
    return f"actions/{inc}/{aid}.json"


def approval_key(channel: str, ts: str) -> str:
    return f"actions/approvals/{channel}_{ts}.json"


def _json(data: Any) -> bytes:
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


class Service:
    def __init__(self, cfg: config.Config, deps: Deps) -> None:
        self.cfg = cfg
        self.d = deps
        self.ex = audit.Executor()  # 지금 처리하는 Lambda 요청(Lambda 는 한 실행 환경에서 요청을 하나씩 처리한다)

    # ================= 입구 =================
    def handle(self, event: Any, executor: audit.Executor | None = None) -> dict[str, Any]:
        self.ex = executor or audit.Executor()
        out = self._handle(event)
        if self.ex.request_id:
            out["lambda_request_id"] = self.ex.request_id  # 수신기 로그와 이 Lambda 의 로그·실행 기록을 잇는 값
        return out

    def _handle(self, event: Any) -> dict[str, Any]:
        if not isinstance(event, dict):
            return {"result": "rejected", "reason": "요청 형식 오류"}
        op, channel, ts = event.get("op"), event.get("channel"), event.get("thread_ts")
        if op != "execute" or not isinstance(channel, str) or not isinstance(ts, str) or not _TS.match(ts):
            return {"result": "rejected", "reason": "요청 형식 오류(op, channel, thread_ts)"}
        if channel != self.cfg.slack_channel:
            return {"result": "rejected", "reason": "사건 채널이 아니다"}
        try:
            return self.execute(channel, ts)
        except Reject as e:
            self._log("rejected", op=op, reason=e.reason)
            if e.post_to:
                self._reply(channel, e.post_to, report.reject_reply(e.incident_id, e.reason))
            return {"result": "retry" if e.retry else "rejected", "reason": e.reason}
        except (Unavailable, SlackError, KubeError, Gone) as e:
            # 실행 전 단계의 조회 실패(실행 중 실패는 execute 안에서 따로 기록한다). 아무것도 실행하지 않았다.
            self._log("error", op=op, error=mask.err(e))
            return {"result": "error", "reason": mask.cut(str(e), 200)}

    # ================= 실제 대상 확인(R3, R4, firing) =================
    def _verify_live(self, st: dict[str, Any], act: actions.Action) -> tuple[list[str], list[str], dict[str, Any]]:
        return verify_pod(self.d.kube, st, act, self.d.now())

    # ================= execute =================
    def execute(self, channel: str, thread_ts: str) -> dict[str, Any]:
        """실행하지 않고 끝나면(거부, 조회 실패) 그 사실을 actions/attempts/ 에 남긴다. 남기지 못해도 결과는 바뀌지 않는다."""
        att = audit.Attempt()
        try:
            return self._execute(channel, thread_ts, att)
        except Reject as e:
            e.incident_id = att.incident_id
            if not e.retry:
                self._not_executed(att, e.code, e.reason)
            raise
        except (Unavailable, SlackError, KubeError, Gone) as e:
            self._not_executed(att, "record_unavailable" if att.stage in ("claim", "consume", "record") else "check_unavailable", mask.err(e))
            raise

    def _not_executed(self, att: audit.Attempt, code: str, reason: str) -> None:
        if att.skip or not att.incident_id:
            return  # 이미 실행 기록이 있거나 어느 사건인지 모른다: 로그에만 남는다
        saved = audit.save_attempt(self.d.store, att, code, reason, self.ex, self.d.now(), self.d.sleep)
        self._log("not_executed", incident=att.incident_id, action=att.action_id[:12], stage=att.stage, code=code, attempt_record=saved)

    def _execute(self, channel: str, thread_ts: str, att: audit.Attempt) -> dict[str, Any]:
        skey, st = self._find_by_thread(channel, thread_ts)
        inc = str(st.get("incident_id") or "")
        if not _INC.match(inc):
            raise Reject("사건 번호 형식 오류", post_to=thread_ts)
        att.incident_id, att.task_id = inc, str(st.get("task_id") or "")
        th = obj(st, "thread")
        if th.get("status") != "posted" or th.get("channel") != channel or th.get("ts") != thread_ts:
            raise Reject("이 스레드는 이 사건의 정식 스레드가 아니다(다른 사건·중복 보고서 스레드의 승인은 쓰지 않는다)",
                         post_to=thread_ts, code="state_changed")
        if st.get("status") != "open":
            raise Reject("사건이 이미 해소됐다(실행하지 않는다)", post_to=thread_ts, code="state_changed")
        ax = obj(st, "approval_executor")
        pa, plan = obj(st, "pending_action"), obj(ax, "plan")
        if not pa:
            last = obj(ax, "last")
            if last.get("action_id"):
                att.skip = True
                return self._previous(channel, thread_ts, skey, inc, str(last["action_id"]))
            raise Reject("승인 대기 중인 조치안이 없다", post_to=thread_ts)
        aid = str(pa.get("action_id") or "")
        att.action_id, att.plan_id, att.kind = aid, str(plan.get("plan_id") or ""), str(pa.get("kind") or "")
        rec = self.d.store.get(action_key(inc, aid))
        if rec is not None:
            att.skip = True
            return self._previous(channel, thread_ts, skey, inc, aid)
        bad = rules.r1(st)
        if bad:
            raise Reject("; ".join(bad), post_to=thread_ts)
        if pa.get("occurrence") != st.get("reopen_count"):
            raise Reject("조치안이 재발 전 발생의 것이다(occurrence 불일치)", post_to=thread_ts, code="state_changed")
        if plan.get("action_id") != aid or plan.get("message_ts") != pa.get("message_ts") or plan.get("thread_ts") != thread_ts:
            raise Reject("승인 요청 기록이 맞지 않는다", post_to=thread_ts)
        act = actions.Action(str(pa.get("kind")), {k: str(v) for k, v in (pa.get("target") or {}).items()}, aid)
        bad = self._target_problem(st, inc, act)
        if bad:
            raise Reject(bad, post_to=thread_ts, code="target_changed")
        att.stage = "approval"
        fresh = self._thread_approvals(channel, thread_ts, st, inc, act)
        approval = next((m for m in fresh if self.d.store.get(approval_key(channel, str(m["ts"]))) is None), None)
        if approval is None:
            raise Reject("R2-1: 이미 사용한 승인이다(새로 승인해야 한다)", post_to=thread_ts)

        att.approval_ts, att.approval_user = str(approval["ts"]), str(approval.get("user") or "")

        # 실제 대상 재검증
        att.stage = "verify"
        live, warnings, _ = self._verify_live(st, act)
        if live:
            raise Reject("실행 전 재검증 실패:\n- " + "\n- ".join(live[:8]), post_to=thread_ts, code="target_changed")

        # 상태 선점: 검증한 조치안 버전이 그대로일 때만 inflight 를 기록한다(그 뒤의 재등록은 막힌다).
        att.stage = "claim"
        pid = str(plan["plan_id"])
        claimed_at = timeutil.iso(self.d.now())

        def claim(s: dict[str, Any]) -> bool:
            self._still_same(s, inc, channel, thread_ts, aid, pid, str(pa["message_ts"]))
            ax2 = l5(s)
            infl = obj(ax2, "inflight")
            if infl and not self._stale(infl.get("claimed_at")):
                raise Abort("다른 실행이 진행 중이다")
            ax2["inflight"] = {"action_id": aid, "plan_id": pid, "approval_ts": approval["ts"], "claimed_at": claimed_at}
            return True

        try:
            mutate(self.d.store, skey, claim, sleep=self.d.sleep)
        except Abort as e:
            raise Reject(f"승인 확인 뒤 사건 상태·조치안이 바뀌었다({e.reason}). 실행하지 않는다", post_to=thread_ts,
                         code="state_changed") from None

        user = str(approval.get("user"))
        base_rec = {"incident_id": inc, "action_id": aid, "plan_id": pid, "kind": act.kind, "target": act.target,
                    "state_key": skey, "occurrence": int(st.get("reopen_count") or 0),
                    "approval": {"channel": channel, "thread_ts": thread_ts, "ts": approval["ts"], "user": user},
                    "claimed_at": claimed_at}
        att.stage, att.approval_consumed = "consume", None
        try:
            self.d.store.put(approval_key(channel, str(approval["ts"])), _json({**base_rec, "consumed_at": claimed_at}),
                             if_none_match=True)
            att.approval_consumed = True
        except Precondition:
            att.approval_consumed = True
            self._release(skey, aid)
            raise Reject("R2-1: 이미 사용한 승인이다(새로 승인해야 한다)", post_to=thread_ts) from None
        except Unavailable:
            self._release(skey, aid)
            raise
        # 실행 직전 재검증: 선점·승인 소비 뒤에 바뀐 것이 없는지 S3·Slack·실제 대상을 다시 읽는다. 실패하면 실행하지 않는다.
        # 실행 기록을 만들기 전이므로, 같은 조치는 새 승인으로 다시 시도할 수 있다(소비한 승인은 다시 쓰지 않는다).
        att.stage = "preflight"
        pre, warnings, pre_info = self._preflight(channel, thread_ts, skey, inc, act, pid, str(pa["message_ts"]),
                                                  str(approval["ts"]), claimed_at)
        if pre:
            self._release(skey, aid)
            raise Reject("실행 직전 재검증 실패. 실행하지 않았다(사용한 승인은 다시 쓸 수 없으므로 새로 승인해야 한다):\n- " +
                         "\n- ".join(pre[:8]), post_to=thread_ts, code=str(pre_info.get("code") or "target_changed"))
        # 실행 기록은 변경 요청보다 먼저 만든다. api_calls 가 null 이면 "요청했는지 확인할 수 없다"는 뜻이다(중단된 실행).
        att.stage = "record"
        base_rec = {**base_rec, **self._audit_fields(st, plan, act, str(approval["ts"])),
                    "approvals_seen": [str(m.get("ts")) for m in fresh][:10]}
        try:
            etag = self.d.store.put(action_key(inc, aid), _json({**base_rec, "status": "executing"}), if_none_match=True)
        except Precondition:
            att.skip = True
            self._release(skey, aid)
            return self._previous(channel, thread_ts, skey, inc, aid)
        except Unavailable:
            self._release(skey, aid)
            raise

        att.skip = True
        self._log("executing", incident=inc, action=aid[:12], kind=act.kind)
        # executed_at 은 실행 요청 직전 시각이다. Collector 는 이 시각 뒤에 만들어진 Pod 를 새 Pod 로 본다
        # (삭제 직후 ReplicaSet 이 바로 새 Pod 를 만들므로 끝난 시각을 쓰면 새 Pod 를 놓친다).
        started_at = timeutil.iso(self.d.now())
        trace = Trace(self.ex, self.d.now)
        outcome = self._pod_delete(act, trace)
        outcome.warnings = warnings + outcome.warnings
        rec_full = {**base_rec, "started_at": started_at, "status": outcome.status, "detail": outcome.detail, "finished_at": timeutil.iso(self.d.now()),
                    "result_code": outcome.code, "api_calls": trace.calls,
                    "pod_uid": outcome.pod_uid, "warnings": outcome.warnings}
        rec_full.update(self._audit_after(rec_full))  # 요청을 보낸 뒤의 확인·기록. 실패해도 실행 결과는 그대로다
        return self._finish(channel, thread_ts, skey, inc, rec_full, etag)

    def _audit_after(self, rec: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        try:
            out["match"] = report.verify_match(rec)
        except Exception as e:  # noqa: BLE001
            self._log("audit_match_failed", error=mask.err(e))
        try:
            who = report.principal(self.d.kube.whoami())
            if who:
                out["executor_identity"] = {"principal": who, "source": "SelfSubjectReview"}
        except Exception as e:  # noqa: BLE001 - 주체 조회 실패가 이미 끝난 조치를 바꾸지 않는다
            self._log("audit_identity_failed", error=mask.err(e))
        return out

    def _target_problem(self, st: dict[str, Any], inc: str, act: actions.Action) -> str:
        """상태에 적힌 대상이 허용 범위이고 식별자와 맞는가(상태가 잘못 기록돼도 범위 밖을 지우지 않는다)."""
        key = obj(st, "key")
        why = actions.allowed(key, self.cfg.test_workloads)
        if why:
            return why
        t = act.target
        if act.kind != actions.POD_DELETE or set(t) != {"pod", "uid", "reason"} or t["reason"] != actions.REASON_OF[key["fault_class"]]:
            return "승인 대상의 종류·사유가 사건과 맞지 않다"
        if act.action_id != actions.action_id(inc, t):
            return "승인 대상과 조치 식별자가 다르다"
        return ""

    def _audit_fields(self, st: dict[str, Any], plan: dict[str, Any], act: actions.Action, approval_ts: str) -> dict[str, Any]:
        """실행 기록에 더하는 연결 정보: 조사, 승인 요청, Lambda 실행, 보내려는 요청(아직 보내지 않았다)."""
        ax = obj(st, "approval_executor")
        return {
            "record_version": audit.RECORD_VERSION,
            "diagnosis": obj(ax, "diagnosis"), "before": obj(ax, "before"),
            "request_message": obj(obj(ax, "messages"), "request"),
            "trace": {"task_id": st.get("task_id"), "match_method": st.get("match_method"), "evidence_prefix": st.get("prefix"),
                      "request_id": obj(st, "report").get("request_id")},
            "approved": {"message_ts": plan.get("message_ts"), "message_sha256": plan.get("message_sha256"),
                         "approved_at": timeutil.iso(ts_time(approval_ts))},
            "executor": self.ex.record(), "planned_calls": [delete_call(act.target["pod"], act.target["uid"])],
            "api_calls": None, "result_code": None}

    def _thread_approvals(self, channel: str, thread_ts: str, st: dict[str, Any], inc: str,
                          act: actions.Action) -> list[dict[str, Any]]:
        """스레드를 다시 읽어 승인 요청 메시지가 그대로인지 보고, 그 뒤의 유효한 승인(유효 시간 안, 오래된 순)을 돌려준다."""
        pa, plan = obj(st, "pending_action"), obj(obj(st, "approval_executor"), "plan")
        msgs = self.d.slack.thread(channel, thread_ts)
        pm = next((m for m in msgs if str(m.get("ts")) == str(pa.get("message_ts"))), None)
        if pm is None or pm.get("subtype") not in (None, "", "bot_message") or pm.get("bot_id") != self.cfg.approval_bot_id:
            raise Reject("승인 요청 메시지가 없거나 IncidentOps 가 쓴 것이 아니다. 승인을 쓰지 않는다", post_to=thread_ts, code="plan_changed")
        if pm.get("edited") or actions.sha256(str(pm.get("text") or "")) != plan.get("message_sha256"):
            raise Reject("게시 뒤 승인 요청 메시지가 수정됐다. 승인을 쓰지 않는다", post_to=thread_ts, code="plan_changed")
        cands, why = rules.approvals(msgs, str(pa["message_ts"]), inc, actions.approval_id(act.action_id), self.cfg.approvers)
        if not cands:
            raise Reject(why, post_to=thread_ts)
        now = self.d.now()
        window = timedelta(seconds=self.cfg.approval_window_seconds)
        fresh = [m for m in cands if now - window <= ts_time(str(m["ts"])) <= now + timedelta(seconds=self.cfg.clock_skew_seconds)]
        if not fresh:
            raise Reject(f"R2-1: 승인 유효 시간({self.cfg.approval_window_seconds // 60}분)이 지났다", post_to=thread_ts)
        return fresh

    def _preflight(self, channel: str, thread_ts: str, skey: str, inc: str, act: actions.Action, pid: str, mts: str,
                   approval_ts: str, claimed_at: str) -> tuple[list[str], list[str], dict[str, Any]]:
        """실행 직전 마지막 확인. (문제, 경고, 표시 정보). 조회가 하나라도 실패하면 확인 불가로 보고 실행하지 않는다."""
        try:
            got = self.d.store.get(skey)
            if got is None:
                return ["사건 상태가 없어졌다(해소됨)"], [], {"code": "state_changed"}
            s = decode(got[0])
            try:
                self._still_same(s, inc, channel, thread_ts, act.action_id, pid, mts)
            except Abort as e:
                return [f"승인 확인 뒤 사건 상태·조치안이 바뀌었다({e.reason})"], [], {"code": "state_changed"}
            infl = obj(obj(s, "approval_executor"), "inflight")
            if (infl.get("action_id"), infl.get("plan_id"), infl.get("approval_ts"), infl.get("claimed_at")) != \
                    (act.action_id, pid, approval_ts, claimed_at):
                return ["실행 선점이 이 요청의 것이 아니다(다른 실행이 이어받았다)"], [], {"code": "state_changed"}
            try:
                fresh = self._thread_approvals(channel, thread_ts, s, inc, act)
            except Reject as e:
                return [e.reason], [], {"code": e.code}
            if approval_ts not in {str(m.get("ts")) for m in fresh}:
                return ["R2-1: 사용한 승인 메시지가 수정·삭제됐거나 더 이상 유효하지 않다"], [], {"code": "approval_rejected"}
            return self._verify_live(s, act)
        except (Unavailable, SlackError, KubeError, Gone, ValueError) as e:
            return [f"확인 조회 실패({mask.cut(mask.err(e), 160)}). 확인할 수 없으므로 실행하지 않는다"], [], {"code": "check_unavailable"}

    def _find_by_thread(self, channel: str, thread_ts: str) -> tuple[str, dict[str, Any]]:
        """색인으로 사건을 찾는다. 색인이 없으면(등록 중 색인 쓰기 실패 등) 열린 사건에서 찾고 색인을 다시 만든다."""
        raw = self.d.store.get(index_key(channel, thread_ts))
        if raw is not None:
            try:
                idx = json.loads(raw[0].decode("utf-8"))
                skey = str(idx["state_key"])
            except (ValueError, KeyError, TypeError):
                raise Reject("스레드 색인 형식 오류", post_to=thread_ts) from None
            got = self.d.store.get(skey)
            if got is None or not skey.startswith("state/open/"):
                raise Reject("등록된 사건을 찾을 수 없다(해소됐거나 키가 바뀜)", post_to=thread_ts)
            st = decode(got[0])
            if st.get("incident_id") != idx.get("incident_id"):
                raise Reject("스레드 색인의 사건과 상태의 사건이 다르다", post_to=thread_ts)
            return skey, st
        hits = [(k, s) for k, s in load_open(self.d.store)
                if obj(s, "thread").get("channel") == channel and obj(s, "thread").get("ts") == thread_ts]
        if len(hits) != 1:
            raise Reject("등록되지 않은 스레드다(이 스레드의 승인은 쓰지 않는다)", post_to=thread_ts)
        skey, st = hits[0]
        try:
            self._ensure_index(channel, thread_ts, str(st.get("incident_id")), skey)
        except (Reject, Unavailable) as e:
            self._log("index_repair_failed", error=mask.cut(str(e), 200))
        return skey, st

    def _ensure_index(self, channel: str, root: str, inc: str, skey: str) -> None:
        try:
            self.d.store.put(index_key(channel, root), index_body(channel, root, inc, skey, timeutil.iso(self.d.now())), if_none_match=True)
            return
        except Precondition:
            pass
        raw = self.d.store.get(index_key(channel, root))
        try:
            cur = json.loads(raw[0].decode("utf-8")) if raw else {}
        except ValueError:
            cur = {}
        if cur.get("incident_id") != inc or cur.get("state_key") != skey:
            raise Reject("이 스레드는 이미 다른 사건에 등록돼 있다", post_to=root)

    def _still_same(self, s: dict[str, Any], inc: str, channel: str, thread_ts: str, aid: str, pid: str, mts: str) -> None:
        th, pa, plan = obj(s, "thread"), obj(s, "pending_action"), obj(obj(s, "approval_executor"), "plan")
        if s.get("incident_id") != inc or s.get("status") != "open":
            raise Abort("사건이 해소됐거나 바뀌었다")
        if th.get("channel") != channel or th.get("ts") != thread_ts or th.get("status") != "posted":
            raise Abort("정식 스레드가 바뀌었다")
        if rules.r1(s):
            raise Abort("조사 매칭·발생 조건이 바뀌었다")
        if pa.get("action_id") != aid or pa.get("message_ts") != mts or plan.get("plan_id") != pid:
            raise Abort("조치안이 바뀌었다")
        if pa.get("occurrence") != s.get("reopen_count"):
            raise Abort("사건이 재발했다")

    def _stale(self, claimed_at: Any) -> bool:
        t = timeutil.parse(claimed_at if isinstance(claimed_at, str) else None)
        return t is None or self.d.now() - t > timedelta(seconds=self.cfg.stale_seconds)

    def _release(self, skey: str, aid: str) -> None:
        """실행 전에 멈췄을 때 inflight 를 지운다(실패해도 stale_seconds 뒤에는 무시된다)."""
        def fn(s: dict[str, Any]) -> bool:
            ax = l5(s)
            if obj(ax, "inflight").get("action_id") != aid:
                return False
            ax["inflight"] = None
            return True
        try:
            mutate(self.d.store, skey, fn, sleep=self.d.sleep)
        except (Gone, Unavailable, Conflict) as e:
            self._log("release_failed", error=mask.err(e))

    # ================= 실행 =================
    def _pod_delete(self, act: actions.Action, trace: Trace) -> Outcome:
        name, uid = act.target["pod"], act.target["uid"]
        try:
            r = self.d.kube.delete_pod(name, uid, trace)
        except http.NotSent as e:
            return Outcome("failed", f"삭제 요청을 보내지 못했다({e})", "not_sent")
        except http.Uncertain as e:
            return self._confirm_pod(act, f"삭제 응답 없음({e})")
        if r.status in (200, 202):
            return Outcome("executed", "Pod 삭제 요청 성공(UID 조건부)", "ok", pod_uid=uid)
        if r.status == 409:
            return Outcome("external", "UID 가 달라 삭제되지 않았다(대상 Pod 가 이미 외부에서 교체됐다)", "target_replaced")
        if r.status == 404:
            return Outcome("external", "삭제 요청 전에 Pod 가 없어졌다(외부 변경)", "target_replaced")
        if r.status >= 500:
            return self._confirm_pod(act, f"삭제 응답 HTTP {r.status}")
        return Outcome("failed", f"삭제 거부 HTTP {r.status}", "api_rejected")

    def _confirm_pod(self, act: actions.Action, why: str) -> Outcome:
        """결과를 모를 때 읽기 조회로 관찰만 한다(다시 삭제하지 않는다). 결과는 확정하지 않는다(uncertain).

        - 아직 그대로: 요청이 늦게 처리될 수 있으므로 실패로 확정하지 않는다.
        - 삭제·교체됨: Lambda 요청의 결과인지 다른 주체(롤아웃·사람)의 작업인지 구분할 수 없다.
        """
        try:
            pod = self.d.kube.get_pod(act.target["pod"])
        except KubeError as e:
            return Outcome("uncertain", f"{why}. 확인 조회도 실패({mask.cut(str(e), 120)})", "unknown", pod_uid=act.target["uid"])
        meta = (pod or {}).get("metadata") or {}
        if pod is None or meta.get("uid") != act.target["uid"] or meta.get("deletionTimestamp"):
            return Outcome("uncertain", f"{why}. 조회 결과 Pod 가 삭제(교체)됐지만 Lambda 요청의 결과인지 외부 작업인지 확정할 수 없다", "unknown",
                           pod_uid=act.target["uid"])
        return Outcome("uncertain", f"{why}. 조회 결과 Pod 가 아직 그대로다. 요청이 늦게 처리될 수 있어 실패로 확정하지 않는다", "unknown",
                       pod_uid=act.target["uid"])

    def _finish(self, channel: str, thread_ts: str, skey: str, inc: str, rec: dict[str, Any], etag: str | None) -> dict[str, Any]:
        aid = rec["action_id"]
        saved, why = audit.save_result(self.d.store, action_key(inc, aid), rec, etag or "", self.d.sleep)
        if not saved:
            self._log("record_save_failed", action=aid[:12], error=why)
        state_ok = self._apply_last(skey, inc, rec)
        self._log("finished", incident=inc, action=aid[:12], status=rec["status"], code=rec.get("result_code"), record=saved, state=state_ok,
                  calls=audit.summary(rec.get("api_calls")))
        self._report_result(channel, thread_ts, skey, inc, rec, saved and state_ok)
        return {"result": rec["status"], "incident_id": inc, "action_id": aid, "detail": mask.cut(rec["detail"], 200),
                "recorded": saved and state_ok}

    def _report_result(self, channel: str, thread_ts: str, skey: str, inc: str, rec: dict[str, Any], recorded: bool) -> None:
        """결과 보고서를 게시하고 게시한 글을 실행 기록에 덧붙인다. 여기의 실패는 실행 결과를 바꾸지 않는다."""
        notes = []
        if rec["status"] == "executed":
            notes.append("삭제 요청이 처리됐다는 뜻이며, 장애가 복구됐는지는 아직 확인 전입니다. Collector가 확인한 뒤 이 스레드에 알려 드립니다.")
        if rec["status"] == "uncertain":
            notes.append("자동으로 다시 실행하지 않습니다. 실제 상태를 확인한 뒤 필요하면 새 조치안으로 다시 승인해 주세요.")
        if rec["status"] == "external":
            notes.append("IncidentOps가 실행한 복구가 아닙니다. 대상이 외부에서 바뀌었으므로 실제 상태를 확인해 주세요.")
        if not recorded:
            notes.append("기록 저장에 일부 실패했습니다. 같은 스레드에서 다시 요청하면 실행하지 않고 기록만 맞춥니다.")
        try:
            got = self.d.store.get(skey)
            st = decode(got[0]) if got else {}
            diag = rec.get("diagnosis") or obj(obj(st, "approval_executor"), "diagnosis")
            text = report.result(st, inc, rec, diag, slack.link(channel, rec["approval"]["ts"]), notes)
        except Exception as e:  # noqa: BLE001 - 보고서를 못 만들어도 결과는 알린다
            self._log("report_render_failed", error=mask.err(e))
            text = "\n".join([f"[복구 실행 결과] {inc} · 결과 {rec['status']} · 조치 {str(rec.get('action_id'))[:12]}",
                              *[f"- {n}" for n in notes]])
        ts = self._reply(channel, thread_ts, text)
        try:
            key = action_key(inc, rec["action_id"])
            got = self.d.store.get(key)
            if got is None:
                return
            saved = json.loads(got[0].decode("utf-8"))
            saved["result_message"] = {"posted": ts is not None, "ts": ts or "",
                                       "text": re.sub(r"https?://[^\s)|>]+", "(링크 생략)", text), "at": timeutil.iso(self.d.now())}
            self.d.store.put(key, _json(saved), if_match=got[1])
        except Exception as e:  # noqa: BLE001
            self._log("result_message_record_failed", action=str(rec.get("action_id"))[:12], error=mask.err(e))

    def _apply_last(self, skey: str, inc: str, rec: dict[str, Any]) -> bool:
        aid = rec["action_id"]

        def fn(s: dict[str, Any]) -> bool:
            if s.get("incident_id") != inc:
                raise Abort("사건이 바뀌었다")
            la = obj(s, "last_action")
            ax = l5(s)
            changed = False
            if la.get("action_id") != aid or la.get("status") != rec["status"]:
                la_new = {"action_id": aid, "kind": rec["kind"], "status": rec["status"],
                          "executed_at": rec.get("started_at") or rec.get("claimed_at"), "occurrence": rec["occurrence"]}
                # Go LastAction 의 pod_uid 는 omitempty 다. 빈 값은 쓰지 않아 두 언어의 결과를 같게 한다.
                la_new.update({k: rec[k] for k in ("pod_uid",) if rec.get(k)})
                s["last_action"] = la_new
                changed = True
            if obj(s, "pending_action").get("action_id") == aid:
                s["pending_action"] = None
                ax["plan"] = None
                changed = True
            if obj(ax, "inflight").get("action_id") == aid:
                ax["inflight"] = None
                changed = True
            # 실행 기록 저장이 실패해도 나중에 복구할 수 있도록 감사 정보를 L5 전용 영역에 함께 남긴다(Go 가 그대로 보존한다)
            last = {"action_id": aid, "plan_id": rec["plan_id"], "status": rec["status"], "approval_ts": rec["approval"]["ts"],
                    "approval_user": rec["approval"].get("user"),
                    **{k: rec[k] for k in ("result_code", "finished_at", "started_at", "api_calls") if k in rec}}
            if ax.get("last") != last:
                ax["last"] = last
                changed = True
            return changed

        try:
            mutate(self.d.store, skey, fn, sleep=self.d.sleep)
            return True
        except (Abort, Gone, Unavailable, Conflict) as e:
            self._log("state_save_failed", action=aid[:12], error=mask.err(e) if not isinstance(e, Abort) else e.reason)
            return False

    def _previous(self, channel: str, thread_ts: str, skey: str, inc: str, aid: str) -> dict[str, Any]:
        """같은 조치의 재요청(R5): 다시 실행하지 않는다. 중단된 실행은 읽기 조회로 결과만 확인하고 기록을 맞춘다."""
        got = self.d.store.get(action_key(inc, aid))
        if got is None:
            raise Reject("이전 실행 기록을 찾을 수 없다", post_to=thread_ts)
        try:
            rec = json.loads(got[0].decode("utf-8"))
        except ValueError:
            raise Reject("이전 실행 기록 형식 오류", post_to=thread_ts) from None
        if rec.get("status") == "executing":
            if not self._stale(rec.get("claimed_at")):
                raise Reject("같은 조치를 실행하는 중이다", retry=True)
            act = actions.Action(str(rec.get("kind")), {k: str(v) for k, v in (rec.get("target") or {}).items()}, aid)
            known = self._recorded_result(skey, aid)
            if known is not None:
                # 실행 결과는 상태(approval_executor.last)에 남았고 실행 기록 갱신만 실패했다: 다시 조회하지 않고 그 결과로 맞춘다
                out = Outcome(known["status"], "실행 기록 복구: 사건 상태에 남은 결과를 옮겼다", str(known.get("result_code") or "unknown"),
                              pod_uid=str(known.get("pod_uid") or ""))
            else:
                out = self._confirm_pod(act, "이전 실행이 결과를 기록하기 전에 중단됐다")
            at = timeutil.iso(self.d.now())
            rec.update({k: known[k] for k in ("started_at",) if known and known.get(k)})
            rec.update({"status": out.status, "detail": out.detail, "finished_at": (known or {}).get("finished_at") or at,
                        "result_code": out.code, "api_calls": (known or {}).get("api_calls"),
                        "repair": {"request_id": self.ex.request_id, "at": at, "source": "state" if known else "read_check",
                                   "api_calls": []},  # 복구는 변경 요청을 보내지 않는다
                        "pod_uid": out.pod_uid,
                        "warnings": out.warnings, "repaired": True})
            return self._finish(channel, thread_ts, skey, inc, rec, got[1])
        ok = self._apply_last(skey, inc, rec)
        self._reply(channel, thread_ts, report.previous_notice(inc, {**rec, "action_id": aid}, ok))
        return {"result": "previous", "incident_id": inc, "action_id": aid, "status": rec.get("status")}

    def _recorded_result(self, skey: str, aid: str) -> dict[str, Any] | None:
        """상태에 이 조치의 최종 결과가 남아 있으면 {status, 감사 정보, pod_uid}."""
        try:
            got = self.d.store.get(skey)
            st = decode(got[0]) if got else {}
        except (Unavailable, ValueError):
            return None
        last, la = obj(obj(st, "approval_executor"), "last"), obj(st, "last_action")
        if last.get("action_id") != aid or last.get("status") not in ("executed", "failed", "external", "uncertain"):
            return None
        return {**{k: last.get(k) for k in ("status", "result_code", "finished_at", "started_at", "api_calls")}, **({k: la.get(k) for k in ("pod_uid",)} if la.get("action_id") == aid else {})}

    # ================= 공통 =================
    def _reply(self, channel: str, thread_ts: str, text: str) -> str | None:
        try:
            return self.d.slack.post(channel, thread_ts, text)
        except SlackError as e:
            self._log("slack_post_failed", error=mask.err(e))
            return None

    def _log(self, event: str, calls: list[dict[str, Any]] | None = None, **kw: Any) -> None:
        # request_id·api_calls 는 형식을 확인한 식별자뿐이라 마스킹하지 않는다(UUID 의 숫자 12자리가 계정 ID 로 가려지면 대조할 수 없다)
        ids = {"request_id": self.ex.request_id} if self.ex.request_id else {}
        extra = {"api_calls": calls} if event == "finished" else {}
        log.info(json.dumps({"event": event, **ids, **{k: mask.value(v) for k, v in kw.items()}, **extra}, ensure_ascii=False))
