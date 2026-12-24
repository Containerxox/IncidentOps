"""L4 의 승인 요청: 관문 -> 대상 선정 -> 조건 확인 -> 선점 -> Slack 게시 -> pending_action 기록.

EKS 는 읽기만 한다(L4 의 RBAC 에 delete 가 없다). 대상 Pod 는 EKS 의 현재 상태에서만 고른다.
- 확인(관문·대상·조건) 중의 조회 오류는 예외로 올린다. 아직 아무것도 쓰지 않았으므로 Lambda 재시도가 처음부터 다시 한다.
- 선점(report) 뒤에는 예외를 올리지 않는다(재시도가 Slack 에 두 번 게시하지 않게 한다). 선점 뒤에 죽으면 report=requested 가
  남고 Collector 감시 루프(report_timeout)가 알린다.
- 자동 복구 대상이 아니면 조용히 끝낸다(report=skipped, 사유는 상태와 로그). 사람에게는 DevOps Agent 의 조사 카드가 이미 있다.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable

from . import actions, config, directive, live, mask, rules, timeutil
from .slack import SlackError
from .state import Abort, Gone, decode, l5, mutate, obj
from .store import Precondition, Store, Unavailable

log = logging.getLogger("approver")

MAX_EVIDENCE_FILES = 40  # [가정]
MAX_EVIDENCE_BYTES = 2_000_000  # [가정] 파일 하나. 넘으면 다 확인하지 못한 것이므로 요청하지 않는다
THREAD_CLAIM_STALE = timedelta(seconds=120)  # Collector 의 예외 루트 게시 선점을 기다리는 시간
POSTED, SKIPPED, FAILED, EXISTS = "posted", "skipped", "failed", "exists"


@dataclass
class Deps:
    store: Store
    slack: Any  # slack.Client
    kube: Any  # kube.Client(읽기 권한)
    now: Callable[[], datetime] = timeutil.now
    sleep: Callable[[float], None] = time.sleep


@dataclass
class Result:
    outcome: str  # posted | skipped | failed | exists
    reason: str = ""
    action_id: str = ""
    warnings: list[str] = field(default_factory=list)


class Proposer:
    def __init__(self, cfg: config.ProposeConfig, deps: Deps) -> None:
        self.cfg = cfg
        self.d = deps

    def run(self, state_key: str, incident_id: str, request_id: str, summary: str) -> Result:
        got = self.d.store.get(state_key)
        if got is None:
            return Result(SKIPPED, "사건 상태가 없다(해소됨)")
        st = decode(got[0])
        if st.get("incident_id") != incident_id:
            return Result(SKIPPED, "사건이 바뀌었다")
        if st.get("report") is not None:
            return Result(EXISTS)
        why, act, info, warnings = self._select(st, incident_id, summary)
        if why:
            return self._skip(state_key, incident_id, request_id, why)
        assert act is not None
        return self._post(state_key, st, incident_id, request_id, act, info, warnings)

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

    def _skip(self, skey: str, inc: str, rid: str, why: str) -> Result:
        reason = mask.cut(why, 400)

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
        return Result(SKIPPED, reason)

    def _claim(self, skey: str, st: dict[str, Any], inc: str, rid: str) -> str:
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
            s["report"] = self._report(rid, "requested")
            return True

        mutate(self.d.store, skey, fn, sleep=self.d.sleep)
        return root

    def _post(self, skey: str, st: dict[str, Any], inc: str, rid: str, act: actions.Action, info: dict[str, Any],
              warnings: list[str]) -> Result:
        try:
            root = self._claim(skey, st, inc, rid)
        except Abort as e:
            return Result(SKIPPED, e.reason)
        except Gone:
            return Result(SKIPPED, "사건 상태가 없다(해소됨)")
        text = message(st, inc, act, info, warnings, self.cfg.approval_window_seconds)
        try:
            ts = self.d.slack.post(self.cfg.slack_channel, root, text)
            thread_ts = root or ts
            posted = next((m for m in self.d.slack.thread(self.cfg.slack_channel, thread_ts) if str(m.get("ts")) == ts), None)
            if posted is None or posted.get("bot_id") != self.cfg.approval_bot_id:
                raise SlackError("게시한 메시지를 확인하지 못했다(IO_APPROVAL_BOT_ID 확인)")
            self._bind(skey, inc, rid, act, st, thread_ts, ts, str(posted.get("text") or ""))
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

    def _bind(self, skey: str, inc: str, rid: str, act: actions.Action, st: dict[str, Any], thread_ts: str, ts: str, text: str) -> None:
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


def message(st: dict[str, Any], inc: str, act: actions.Action, info: dict[str, Any], warnings: list[str], window: int) -> str:
    key = obj(st, "key")
    t = act.target
    reasons = ", ".join(info.get("reasons") or []) or t["reason"]
    lines = [
        f"[복구 승인 요청] {inc} · {key.get('namespace')}/{key.get('workload')} · {key.get('fault_class')}",
        "- 조치: Pod 1개 삭제(UID 조건부). 새 Pod 는 Deployment 가 만든다.",
        f"- 대상: {t['pod']} (UID {t['uid'][:8]}…)",
        f"- 지금 상태: Ready 아님 · 확인한 상태 {reasons} · 재시작 {info.get('restarts')}회",
        f"- 영향: 같은 Deployment 의 다른 Ready Pod {info.get('ready_others')}개",
        *(f"- 주의: {w}" for w in warnings),
        "- 한계: 임시 완화다. 근본 원인이 해결됐다는 뜻이 아니다. 원인 설명은 DevOps Agent 조사 카드를 본다.",
        f"- 조사: task {st.get('task_id')}",
        f"- 승인: 승인자가 이 스레드에 아래 한 줄을 그대로 입력한다(입력 후 {window // 60}분 안에만 유효, 1회).",
        actions.phrase(inc, act.action_id),
    ]
    return mask.text("\n".join(lines))
