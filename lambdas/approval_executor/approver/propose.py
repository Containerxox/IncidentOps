"""L4 의 승인 요청: 관문 -> 대상 선정 -> 조건 확인 -> 선점 -> Slack 게시 -> pending_action 기록.

EKS 는 읽기만 한다(L4 의 RBAC 에 delete 가 없다). 대상 Pod 는 EKS 의 현재 상태에서만 고른다.
- 확인(관문·대상·조건) 중의 조회 오류는 예외로 올린다. 아직 아무것도 쓰지 않았으므로 Lambda 재시도가 처음부터 다시 한다.
- 선점(report) 뒤에는 예외를 올리지 않는다(재시도가 Slack 에 두 번 게시하지 않게 한다). 선점 뒤에 죽으면 report=requested 가
  남고 Collector 감시 루프(report_timeout)가 알린다.
- 자동 복구 대상이 아니면 실행 계획·승인란 없는 조사 보고서를 한 번 게시한다(report=reporting -> skipped, 사유는 상태와 로그).
  사건이 이미 해소·교체됐으면 게시하지 않고 기록만 남긴다.
- 보고서에 쓰는 Agent 분석(report.diagnose)은 화면 표시용이다. 관문·대상 선정·승인 검증에는 쓰지 않는다.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable

from . import actions, config, directive, live, mask, report, rules, timeutil
from .kube import delete_call
from .slack import SlackError
from .state import Abort, Gone, decode, l5, mutate, obj
from .store import Precondition, Store, Unavailable

log = logging.getLogger("approver")

MAX_EVIDENCE_FILES = 40  # [가정]
MAX_EVIDENCE_BYTES = 2_000_000  # [가정] 파일 하나. 넘으면 다 확인하지 못한 것이므로 요청하지 않는다
THREAD_CLAIM_STALE = timedelta(seconds=120)  # Collector 의 예외 루트 게시 선점을 기다리는 시간
POSTED, SKIPPED, FAILED, EXISTS, CONFIG_PR = "posted", "skipped", "failed", "exists", "config_pr"
CONFIG_REASON = "설정 복원 Draft PR 을 검토한다(값과 생성 여부는 L6 가 판단한다)"


@dataclass
class Deps:
    store: Store
    slack: Any  # slack.Client
    kube: Any  # kube.Client(읽기 권한)
    now: Callable[[], datetime] = timeutil.now
    sleep: Callable[[float], None] = time.sleep
    config_pr: Callable[[dict[str, str]], None] | None = None  # L6 비동기 호출. 없으면 기능이 꺼져 있다


@dataclass
class Result:
    outcome: str  # posted | skipped | failed | exists | config_pr
    reason: str = ""
    action_id: str = ""
    warnings: list[str] = field(default_factory=list)


class Proposer:
    def __init__(self, cfg: config.ProposeConfig, deps: Deps) -> None:
        self.cfg = cfg
        self.d = deps

    def run(self, state_key: str, incident_id: str, request_id: str, summary: str,
            records: dict[str, Any] | None = None) -> Result:
        got = self.d.store.get(state_key)
        if got is None:
            return Result(SKIPPED, "사건 상태가 없다(해소됨)")
        st = decode(got[0])
        if st.get("incident_id") != incident_id:
            return Result(SKIPPED, "사건이 바뀌었다")
        if st.get("report") is not None:
            # 게시 뒤 L6 호출 전에 중단됐을 수 있다. L6 는 중복 호출에 안전하다
            if obj(l5(st), "proposal").get("config_pr") and st.get("config_pr") is None:
                self._request_pr(state_key, st, incident_id, request_id)
            return Result(EXISTS)
        if self._config_candidate(st, summary):
            return self._skip(state_key, st, incident_id, request_id, CONFIG_REASON, self._diagnose(summary, records), config=True)
        why, act, info, warnings = self._select(st, incident_id, summary)
        diag = self._diagnose(summary, records)
        if why:
            return self._skip(state_key, st, incident_id, request_id, why, diag)
        assert act is not None
        return self._post(state_key, st, incident_id, request_id, act, info, warnings, diag)

    def _diagnose(self, summary: str, records: dict[str, Any] | None) -> dict[str, str]:
        """보고서 표시용. 해석에 실패해도 승인 절차는 그대로 진행한다."""
        try:
            return report.diagnose(summary, records)
        except Exception as e:  # noqa: BLE001
            log.warning(json.dumps({"event": "diagnose_failed", "error": mask.err(e)}))
            return {"source": "none"}

    # ---- 설정 복원 PR ----
    def _config_candidate(self, st: dict[str, Any], summary: str) -> bool:
        """L6 로 넘길지만 판단한다. 값 계산과 실제 검증은 L6 가 다시 한다."""
        key = obj(st, "key")
        if (self.d.config_pr is None or str(key.get("workload", "")) not in self.cfg.pr_workloads
                or st.get("status") != "open" or st.get("reopen_count") != 0):
            return False
        container, why = directive.config_candidate(summary, key)
        if why:
            log.info(json.dumps({"event": "config_candidate_rejected", "reason": mask.text(why)}, ensure_ascii=False))
        return bool(container) and not directive.scan({"investigation_summary.md": summary}, evidence=False)

    def _request_pr(self, skey: str, st: dict[str, Any], inc: str, rid: str) -> None:
        assert self.d.config_pr is not None
        try:
            self.d.config_pr({"incident_id": inc, "state_key": skey, "task_id": str(st.get("task_id") or "")})
        except Exception as e:  # noqa: BLE001 - 호출 실패는 알리고 끝낸다
            log.warning(json.dumps({"event": "config_pr_invoke_failed", "incident": inc, "error": mask.err(e)}))

            def fn(s: dict[str, Any]) -> bool:
                if s.get("incident_id") != inc:
                    return False
                pending = s.get("pending_notices") if isinstance(s.get("pending_notices"), list) else []
                pending.append({"id": f"config_pr_failed-{rid}", "kind": "config_pr_failed", "detail": "PR 생성 함수를 호출하지 못했다"})
                s["pending_notices"] = pending
                return True

            try:
                mutate(self.d.store, skey, fn, sleep=self.d.sleep)
            except (Unavailable, Gone):
                pass

    # ---- 확인(읽기만) ----
    def _select(self, st: dict[str, Any], inc: str, summary: str) -> tuple[str, actions.Action | None, dict[str, Any], list[str]]:
        key = obj(st, "key")
        no: tuple[actions.Action | None, dict[str, Any], list[str]] = (None, {}, [])
        if st.get("status") != "open":
            return ("사건이 이미 해소됐다(개입하지 않는다)", *no)
        if st.get("reopen_count") != 0:
            return ("재발한 사건이다(조사가 현재 발생의 것이 아니다)", *no)
        bad = [p for p in rules.r1(st) if "승인 요청" not in p]  # 승인 요청 기록은 여기서 만든다
        if bad:
            return ("; ".join(bad), *no)
        why = actions.allowed(key, self.cfg.test_workloads) or directive.check(summary, key)
        if why:
            return (why, *no)
        hits = directive.scan({"investigation_summary.md": summary}, evidence=False)
        hits = hits or self._scan_evidence(str(st.get("prefix") or ""), inc)
        if hits:
            return (f"조사 자료에 지시문 형태의 글이 있다({', '.join(hits)[:200]})", *no)

        want = actions.REASON_OF[str(key["fault_class"])]
        workload = str(key["workload"])
        found: list[tuple[actions.Action, dict[str, Any], list[str]]] = []
        rejected: list[str] = []
        for p in self.d.kube.list_pods():
            meta = p.get("metadata") or {}
            if not rules.current_fault(p, want) or meta.get("deletionTimestamp"):
                continue
            target = {"pod": str(meta.get("name")), "uid": str(meta.get("uid")), "reason": want}
            act = actions.Action(actions.POD_DELETE, target, actions.action_id(inc, target))
            problems, warnings, info = live.verify_pod(self.d.kube, st, act, self.d.now())
            if info.get("deployment", workload) != workload:
                continue  # 다른 Deployment 의 Pod
            if problems:
                rejected += problems
            else:
                found.append((act, info, warnings))
        if len(found) == 1:
            return ("", *found[0])
        if found:
            return (f"조건에 맞는 Pod 가 {len(found)}개다(하나일 때만 요청한다)", *no)
        return ("; ".join(dict.fromkeys(rejected))[:400] or f"지금 {want} 상태인 Pod 가 없다(자체 복구됐을 수 있다)", *no)

    def _scan_evidence(self, prefix: str, inc: str) -> list[str]:
        if not (prefix.startswith("incidents/") and prefix.endswith(f"/{inc}/")) or ".." in prefix:
            return ["증거 위치 형식 오류"]
        keys = [k for k in self.d.store.list(prefix) if not k[len(prefix):].startswith(("agent/", "recovery/"))]
        if not keys or len(keys) > MAX_EVIDENCE_FILES:
            return [f"증거 파일 {len(keys)}개(확인할 수 없다)"]
        files: dict[str, str] = {}
        for k in keys:
            got = self.d.store.get(k)
            if got is None or len(got[0]) > MAX_EVIDENCE_BYTES:
                return [f"{k[len(prefix):][:80]}: 읽을 수 없거나 너무 크다"]
            files[k[len(prefix):]] = got[0].decode("utf-8", "replace")
        return directive.scan(files, evidence=True)

    # ---- 기록과 게시 ----
    def _report(self, request_id: str, status: str, **extra: Any) -> dict[str, Any]:
        return {"status": status, "request_id": request_id, "requested_at": timeutil.iso(self.d.now()), "occurrence": 0,
                "bound_at": None, **extra}

    def _skip(self, skey: str, st: dict[str, Any], inc: str, rid: str, why: str, diag: dict[str, str], config: bool = False) -> Result:
        """자동 복구 대상이 아니다. 조사 보고서를 한 번만 게시한다(report 를 먼저 선점해 재시도가 두 번 올리지 않게 한다)."""
        reason = mask.cut(why, 400)
        try:
            root = self._claim(skey, st, inc, rid, status="reporting")
        except (Abort, Gone):
            self._record_skip(skey, inc, rid, reason)  # 해소·교체됐거나 이미 처리한 사건: 게시하지 않는다
            return Result(SKIPPED, reason)
        ts = text = ""
        try:
            text = report.config_review(st, inc, diag) if config else report.investigation_only(st, inc, diag, reason)
            ts = self.d.slack.post(self.cfg.slack_channel, root, text)
        except Exception as e:  # noqa: BLE001 - 게시 실패가 판단 결과(실행하지 않음)를 바꾸지 않는다
            log.warning(json.dumps({"event": "report_post_failed", "incident": inc, "error": mask.err(e)}))
        now = timeutil.iso(self.d.now())

        def fn(s: dict[str, Any]) -> bool:
            rep = obj(s, "report")
            if s.get("incident_id") != inc or rep.get("request_id") != rid or rep.get("status") != "reporting":
                return False
            rep["status"] = "skipped"
            th = obj(s, "thread")
            ax = l5(s)
            ax["proposal"] = {"state": "skipped", "reason": reason, "at": now, **({"config_pr": True} if config and ts else {})}
            ax["diagnosis"] = diag
            if ts:
                if th.get("status") != "posted":
                    th.update({"status": "posted", "ts": ts, "posted_at": now})
                    s["thread"] = th
                ax["messages"] = {**obj(ax, "messages"), "report": {"ts": ts, "text": text}}
            else:
                if th.get("status") == "claimed" and th.get("owner") == "approval":
                    th.update({"status": "failed", "error": "report post failed"})
                pending = s.get("pending_notices") if isinstance(s.get("pending_notices"), list) else []
                pending.append({"id": f"report_failed-{rid}", "kind": "report_failed"})
                s["pending_notices"] = pending
            return True

        try:
            mutate(self.d.store, skey, fn, sleep=self.d.sleep)
        except (Unavailable, Gone) as e:
            log.warning(json.dumps({"event": "state_save_failed", "incident": inc, "error": mask.err(e)}))
        if config and ts:
            self._request_pr(skey, st, inc, rid)
            return Result(CONFIG_PR, reason)
        return Result(SKIPPED, reason)

    def _record_skip(self, skey: str, inc: str, rid: str, reason: str) -> None:
        def fn(s: dict[str, Any]) -> bool:
            if s.get("incident_id") != inc or s.get("report") is not None:
                return False
            s["report"] = self._report(rid, "skipped")
            l5(s)["proposal"] = {"state": "skipped", "reason": reason, "at": timeutil.iso(self.d.now())}
            return True

        try:
            mutate(self.d.store, skey, fn, sleep=self.d.sleep)
        except Gone:
            pass

    def _claim(self, skey: str, st: dict[str, Any], inc: str, rid: str, status: str = "requested") -> str:
        """report 와(필요하면) 정식 스레드를 선점한다. 반환: 답글을 달 스레드 ts(빈 값이면 새 루트를 게시한다)."""
        root = ""

        def fn(s: dict[str, Any]) -> bool:
            nonlocal root
            if s.get("incident_id") != inc or s.get("status") != "open" or s.get("reopen_count") != st.get("reopen_count"):
                raise Abort("사건이 해소됐거나 재발했다")
            if s.get("report") is not None:
                raise Abort("이미 처리한 사건이다")
            th = obj(s, "thread")
            if th.get("status") == "posted":
                if th.get("channel") != self.cfg.slack_channel or not th.get("ts"):
                    raise Abort("정식 스레드가 승인 채널에 있지 않다")
                root = str(th["ts"])
            else:
                claimed = timeutil.parse(th.get("claimed_at")) if th.get("status") == "claimed" else None
                if claimed is not None and self.d.now() - claimed < THREAD_CLAIM_STALE:
                    raise Unavailable("Collector 가 사건 스레드를 게시하는 중이다")  # 쓰기 전이므로 재시도한다
                root = ""
                s["thread"] = {"owner": "approval", "status": "claimed", "channel": self.cfg.slack_channel,
                               "claimed_at": timeutil.iso(self.d.now()), "posted_at": None}
            s["report"] = self._report(rid, status)
            return True

        mutate(self.d.store, skey, fn, sleep=self.d.sleep)
        return root

    def _post(self, skey: str, st: dict[str, Any], inc: str, rid: str, act: actions.Action, info: dict[str, Any],
              warnings: list[str], diag: dict[str, str]) -> Result:
        try:
            root = self._claim(skey, st, inc, rid)
        except Abort as e:
            return Result(SKIPPED, e.reason)
        except Gone:
            return Result(SKIPPED, "사건 상태가 없다(해소됨)")
        try:
            text = message(st, inc, act, info, warnings, self.cfg.approval_window_seconds, diag)
            ts = self.d.slack.post(self.cfg.slack_channel, root, text)
            thread_ts = root or ts
            posted = next((m for m in self.d.slack.thread(self.cfg.slack_channel, thread_ts) if str(m.get("ts")) == ts), None)
            if posted is None or posted.get("bot_id") != self.cfg.approval_bot_id:
                raise SlackError("게시한 메시지를 확인하지 못했다(IO_APPROVAL_BOT_ID 확인)")
            self._bind(skey, inc, rid, act, st, thread_ts, ts, str(posted.get("text") or ""), diag, info)
        except (SlackError, Unavailable, Abort, Gone) as e:
            why = mask.cut(e.reason if isinstance(e, Abort) else mask.err(e), 200)
            self._fail(skey, inc, rid, why)
            return Result(FAILED, why, act.action_id)
        try:
            self.d.store.put(live.index_key(self.cfg.slack_channel, thread_ts),
                             live.index_body(self.cfg.slack_channel, thread_ts, inc, skey, timeutil.iso(self.d.now())), if_none_match=True)
        except (Precondition, Unavailable) as e:
            log.warning(json.dumps({"event": "index_write_failed", "incident": inc, "error": mask.err(e)}))  # L5 가 다시 만든다
        return Result(POSTED, "", act.action_id, warnings)

    def _bind(self, skey: str, inc: str, rid: str, act: actions.Action, st: dict[str, Any], thread_ts: str, ts: str, text: str,
              diag: dict[str, str], info: dict[str, Any]) -> None:
        now = timeutil.iso(self.d.now())
        sha = actions.sha256(text)
        occ = int(st.get("reopen_count") or 0)

        def fn(s: dict[str, Any]) -> bool:
            if s.get("incident_id") != inc or s.get("status") != "open" or obj(s, "report").get("request_id") != rid:
                raise Abort("게시하는 동안 사건이 해소됐거나 바뀌었다")
            th = obj(s, "thread")
            if th.get("status") != "posted":
                th.update({"status": "posted", "ts": thread_ts, "posted_at": now})
                s["thread"] = th
            elif th.get("ts") != thread_ts:
                raise Abort("정식 스레드가 바뀌었다")
            s["report"].update({"status": "bound", "message_ts": ts, "bound_at": now})
            s["pending_action"] = {"action_id": act.action_id, "kind": act.kind, "message_ts": ts, "registered_at": now,
                                   "occurrence": occ, "target": act.target}
            ax = l5(s)
            ax["plan"] = {"action_id": act.action_id, "plan_id": actions.plan_id(act.action_id, ts, sha, occ), "message_ts": ts,
                          "message_sha256": sha, "thread_ts": thread_ts, "registered_at": now}
            ax["proposal"] = {"state": "posted", "at": now}
            # 아래는 표시·감사용이다. 승인 검증은 plan 의 해시와 pending_action 만 쓴다
            ax["diagnosis"] = diag
            ax["before"] = {"pod": act.target["pod"], "uid": act.target["uid"],
                            **{k: info.get(k) for k in ("deployment", "desired", "ready_others", "restarts", "reasons")}}
            ax["messages"] = {**obj(ax, "messages"), "request": {"ts": ts, "text": text}}
            return True

        mutate(self.d.store, skey, fn, sleep=self.d.sleep)

    def _fail(self, skey: str, inc: str, rid: str, why: str) -> None:
        def fn(s: dict[str, Any]) -> bool:
            rep = obj(s, "report")
            if s.get("incident_id") != inc or rep.get("request_id") != rid or rep.get("status") != "requested":
                return False
            rep["status"] = "failed"
            th = obj(s, "thread")
            if th.get("status") == "claimed" and th.get("owner") == "approval":
                th.update({"status": "failed", "error": why})
            l5(s)["proposal"] = {"state": "failed", "reason": why, "at": timeutil.iso(self.d.now())}
            pending = s.get("pending_notices") if isinstance(s.get("pending_notices"), list) else []
            pending.append({"id": f"approval_request_failed-{rid}", "kind": "approval_request_failed", "detail": why})
            s["pending_notices"] = pending
            return True

        try:
            mutate(self.d.store, skey, fn, sleep=self.d.sleep)
        except (Unavailable, Gone) as e:
            log.warning(json.dumps({"event": "state_save_failed", "incident": inc, "error": mask.err(e)}))


def message(st: dict[str, Any], inc: str, act: actions.Action, info: dict[str, Any], warnings: list[str], window: int,
            diag: dict[str, str] | None = None) -> str:
    return report.approval_request(st, inc, diag or {"source": "none"}, delete_call(act.target["pod"], act.target["uid"]),
                                   act.target, info, warnings, window, actions.phrase(inc, act.action_id))
