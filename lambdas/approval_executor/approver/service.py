"""승인 실행 Lambda 처리(op=register_report, op=execute).

입력은 Kiro 가 보낸 Slack 채널과 메시지(스레드) ts 뿐이다. 그 밖의 값은 받지 않고, Slack·S3·GitHub·EKS 를 직접 다시 읽어 판단한다.

[register_report] Kiro 보고서(또는 바뀐 조치안)를 사건의 정식 스레드와 승인 대기 조치안으로 등록한다.
  메시지 직접 확인(R2-0) -> R1 -> 스레드 규칙 -> 조치 블록 해석·본문 일치 -> 실제 대상 확인(R3/R4, firing)
  -> 스레드 색인(If-None-Match) -> 확인 메시지 게시(Lambda 가 확인한 실제 대상) -> 상태 If-Match(thread·report·pending_action)
[execute] 등록된 스레드의 사람 승인을 확인하고 조치를 한 번만 실행한다.
  색인 -> 상태(R1, 발생 번호) -> 이전 실행 기록(R5) -> 스레드 다시 읽기(조치안·확인 메시지 그대로인지, R2-1 승인)
  -> 실제 대상 재검증(R3/R4, firing) -> 상태 선점(inflight, If-Match) -> 승인 소비(If-None-Match)
  -> 실행 직전 재검증(S3 상태·선점, Slack 조치안·승인, 실제 대상) -> 실행 기록 생성(If-None-Match)
  -> 실행(PR 은 승인 상태 기록 -> 병합 직전 재확인 -> 병합) -> 기록(실행 기록 If-Match, 상태 last_action) -> 스레드에 결과 보고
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

from . import actions, audit, config, http, manifests, mask, rules, slack, timeutil
from .audit import Trace
from .github import GitHubError, merge_call, status_call
from .kube import KubeError, delete_call
from .slack import SlackError, ts_key
from .state import Abort, Conflict, Gone, decode, encode, l5, load_open, mutate, obj
from .store import Precondition, Store, Unavailable

log = logging.getLogger("approver")

_TS = re.compile(r"^[0-9]{9,11}\.[0-9]{6}$")
_INC = re.compile(r"^INC-[0-9]{3,}$")
BOUND_BY = "approval-lambda"


class Reject(Exception):
    """요청을 거부한다(아무것도 실행하지 않았다)."""

    def __init__(self, reason: str, *, post_to: str | None = None, retry: bool = False, code: str = "approval_rejected") -> None:
        super().__init__(reason)
        self.reason = reason
        self.code = code  # 감사 기록의 사유 종류: approval_rejected | plan_changed | state_changed | target_changed | check_unavailable
        self.post_to = post_to  # 거부 사유를 게시할 스레드 ts(None 이면 게시하지 않는다)
        self.retry = retry


@dataclass
class Deps:
    store: Store
    slack: Any  # slack.Client
    github: Any  # github.Client
    kube: Any  # kube.Client
    now: Callable[[], datetime] = timeutil.now
    sleep: Callable[[float], None] = time.sleep


@dataclass
class Outcome:
    status: str  # executed | failed | external | uncertain
    detail: str
    code: str  # ok | not_sent | approval_status_failed | precheck_failed | api_rejected | target_replaced | unknown
    merge_sha: str = ""
    pod_uid: str = ""
    warnings: list[str] = field(default_factory=list)


def ts_time(ts: str) -> datetime:
    return datetime.fromtimestamp(int(ts.split(".")[0]), tz=timezone.utc)


def esc(s: str, n: int = 200) -> str:
    """Slack 에 보여 줄 외부 문자열(PR 제목·파일명). 마스킹하고 <, >, & 를 바꿔 멘션·링크가 되지 않게 한다."""
    return mask.cut(s, n).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def index_key(channel: str, ts: str) -> str:
    return f"actions/threads/{channel}_{ts}.json"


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
            out["lambda_request_id"] = self.ex.request_id  # Kiro 실행 기록과 이 Lambda 의 로그·실행 기록을 잇는 값
        return out

    def _handle(self, event: Any) -> dict[str, Any]:
        if not isinstance(event, dict):
            return {"result": "rejected", "reason": "요청 형식 오류"}
        op, channel = event.get("op"), event.get("channel")
        ts = event.get("ts") if op == "register_report" else event.get("thread_ts")
        if op not in ("register_report", "execute") or not isinstance(channel, str) or not isinstance(ts, str) \
                or not _TS.match(ts):
            return {"result": "rejected", "reason": "요청 형식 오류(op, channel, ts|thread_ts)"}
        if channel != self.cfg.slack_channel:
            return {"result": "rejected", "reason": "사건 채널이 아니다"}
        try:
            if op == "register_report":
                return self.register(channel, ts)
            return self.execute(channel, ts)
        except Reject as e:
            self._log("rejected", op=op, reason=e.reason)
            if e.post_to:
                self._reply(channel, e.post_to, ("[보고서 등록 거부] " if op == "register_report" else "[승인 실행 거부] ") + e.reason)
            return {"result": "retry" if e.retry else "rejected", "reason": e.reason}
        except (Unavailable, SlackError, GitHubError, KubeError, Gone) as e:
            # 실행 전 단계의 조회 실패(실행 중 실패는 execute 안에서 따로 기록한다). 아무것도 실행하지 않았다.
            self._log("error", op=op, error=mask.err(e))
            return {"result": "error", "reason": mask.cut(str(e), 200)}

    # ================= register_report =================
    def register(self, channel: str, ts: str) -> dict[str, Any]:
        msgs = self.d.slack.thread(channel, ts)
        msg = next((m for m in msgs if m.get("ts") == ts), None)
        if msg is None:
            raise Reject("보고서 메시지를 찾을 수 없다(삭제됐거나 다른 채널)")
        if msg.get("bot_id") != self.cfg.kiro_bot_id or msg.get("subtype") not in (None, "", "bot_message"):
            raise Reject("Kiro 봇이 쓴 메시지가 아니다")  # 사람·다른 봇의 글에는 답글을 달지 않는다
        thread_ts = str(msg.get("thread_ts") or ts)
        if msg.get("edited"):
            raise Reject("보고서가 수정됐다(수정 전 내용으로 승인받을 수 있으므로 새 메시지로 다시 게시해야 한다)", post_to=thread_ts)
        text = str(msg.get("text") or "")
        incs = set(actions.INC_RE.findall(text))
        reqs = set(actions.REQUEST_RE.findall(text))
        if len(incs) != 1:
            raise Reject("보고서에 사건 번호가 없거나 둘 이상이다", post_to=thread_ts)
        if len(reqs) != 1:
            raise Reject("보고서에 보고 요청 ID(rq-…)가 없거나 둘 이상이다", post_to=thread_ts)
        inc, req = incs.pop(), reqs.pop()
        found = [(k, s) for k, s in load_open(self.d.store) if s.get("incident_id") == inc]
        if len(found) != 1:
            raise Reject(f"{inc} 의 열린 사건이 없거나 둘 이상이다", post_to=thread_ts)
        skey, st = found[0]
        mode, root = self._register_check(st, inc, req, channel, ts, thread_ts)

        # 조치 블록과 실제 대상 확인. 문제가 있으면 보고서(스레드)는 등록하고 조치안은 등록하지 않는다(이전 조치안도 무효).
        problems: list[str] = []
        plan: dict[str, Any] | None = None
        try:
            act = actions.parse(text, inc)
        except actions.BlockError as e:
            act, problems = None, [str(e)]
        msg_sha = actions.sha256(text)
        if act is not None:
            problems += self._plan_static(st, act, text)
            infl = obj(obj(st, "approval_executor"), "inflight")
            if infl and not self._stale(infl.get("claimed_at")):
                raise Reject("이전 승인 조치를 실행하는 중이다(끝난 뒤 다시 등록)", retry=True)
            if not problems:
                live, warnings, shown = self._verify_live(st, act)
                problems += live
            if not problems:
                pid = actions.plan_id(act.action_id, ts, msg_sha, int(st.get("reopen_count") or 0))
                plan = {"action": act, "plan_id": pid, "warnings": warnings, "shown": shown}

        # 스레드 색인(스레드 -> 사건). 상태보다 먼저 만든다: 상태 갱신이 실패해도 남은 색인은 실행 때 상태와 대조하므로 해가 없다.
        self._ensure_index(channel, root, inc, skey)

        cur = obj(obj(st, "approval_executor"), "plan")
        if plan and cur.get("plan_id") == plan["plan_id"] and cur.get("confirm_ts"):
            confirm_ts = str(cur["confirm_ts"])  # 같은 메시지 재등록: 확인 메시지를 다시 올리지 않는다
        elif plan:
            confirm_ts = self._post_confirm(channel, root, inc, st, plan)
            if not confirm_ts:
                problems.append("확인 메시지를 게시하지 못했다(승인을 받을 수 없다)")
                plan = None
        now = self.d.now()

        def apply(s: dict[str, Any]) -> bool:
            if s.get("incident_id") != inc:
                raise Abort("사건이 바뀌었다")
            try:
                self._register_check(s, inc, req, channel, ts, thread_ts)
            except Reject as e:
                raise Abort(e.reason) from None
            ax = l5(s)
            infl2 = obj(ax, "inflight")
            if infl2 and not self._stale(infl2.get("claimed_at")):
                raise Abort("이전 승인 조치를 실행하는 중이다")
            if mode == "root":
                s["thread"] = {"owner": "kiro", "status": "posted", "channel": channel, "ts": ts,
                               "claimed_at": None, "posted_at": timeutil.iso(now)}
            rep = s["report"]
            if rep.get("status") != "bound":
                rep.update({"status": "bound", "message_ts": ts, "bound_at": timeutil.iso(now)})
            ax["bound_by"] = BOUND_BY
            if plan and obj(ax, "plan").get("plan_id") == plan["plan_id"] and \
                    obj(s, "pending_action").get("action_id") == plan["action"].action_id:
                pass  # 같은 조치안 재등록: 등록 시각·확인 메시지를 그대로 둔다
            elif plan:
                a: actions.Action = plan["action"]
                s["pending_action"] = {"action_id": a.action_id, "kind": a.kind, "message_ts": ts,
                                       "registered_at": timeutil.iso(now), "occurrence": int(s.get("reopen_count") or 0),
                                       "target": dict(a.target)}
                ax["plan"] = {"action_id": a.action_id, "plan_id": plan["plan_id"], "message_ts": ts,
                              "message_sha256": msg_sha, "confirm_ts": confirm_ts, "thread_ts": root,
                              "registered_at": timeutil.iso(now)}
            else:
                s["pending_action"] = None
                ax["plan"] = None
            return True

        try:
            mutate(self.d.store, skey, apply, sleep=self.d.sleep)
        except Abort as e:
            if plan:
                self._reply(channel, root, f"[승인 대상 확인 취소] 바로 위 확인 메시지는 무효다({e.reason}). 이 조치안으로는 승인할 수 없다.")
            raise Reject(e.reason, post_to=None) from None
        self._log("registered", incident=inc, mode=mode, plan=bool(plan), problems=len(problems))
        if problems:
            self._reply(channel, root, "[조치안 등록 거부] 이 보고서의 조치안은 승인할 수 없다(보고서는 등록됨).\n- " +
                        "\n- ".join(problems[:8]))
        return {"result": "registered", "incident_id": inc, "thread_ts": root,
                "action_id": plan["action"].action_id if plan else None, "problems": problems}

    def _register_check(self, st: dict[str, Any], inc: str, req: str, channel: str, ts: str,
                        thread_ts: str) -> tuple[str, str]:
        """보고서 등록 조건(R2-0, R1). (mode, 정식 스레드 루트 ts). mode = root | same | reply."""
        if st.get("status") != "open":
            raise Reject("사건이 열린 상태가 아니다", post_to=thread_ts)
        bad = rules.r1(st)
        if bad:
            raise Reject("; ".join(bad), post_to=thread_ts)
        rep = obj(st, "report")
        if rep.get("request_id") != req:
            raise Reject("보고 요청 ID 가 이 사건의 현재 요청과 다르다", post_to=thread_ts)
        if rep.get("status") not in ("requested", "bound"):
            raise Reject("이 사건은 Kiro 보고를 요청한 상태가 아니다", post_to=thread_ts)
        t = ts_time(ts)
        skew = timedelta(seconds=self.cfg.clock_skew_seconds)
        opened = timeutil.parse(st.get("opened_at"))
        requested = timeutil.parse(rep.get("requested_at"))
        if opened is None or t < opened - skew or (requested is not None and t < requested - skew):
            raise Reject("보고서가 사건 발생·보고 요청보다 먼저 게시됐다", post_to=thread_ts)
        th = obj(st, "thread")
        is_root = thread_ts == ts
        if not th or th.get("status") == "failed":
            if not is_root:
                raise Reject("정식 스레드가 없는데 다른 스레드의 답글이다", post_to=thread_ts)
            return "root", ts
        if th.get("status") == "claimed":
            raise Reject("Collector 가 예외 스레드를 게시하는 중이다(잠시 후 다시)", retry=True)
        official = str(th.get("ts") or "")
        if th.get("status") != "posted" or th.get("channel") != channel or not official:
            raise Reject("정식 스레드 상태를 해석할 수 없다", post_to=thread_ts)
        if is_root and ts == official:
            return "same", official
        if not is_root and thread_ts == official:
            return "reply", official
        why = "예외 스레드가 이미 있으므로 보고서는 그 스레드의 답글이어야 한다" if th.get("owner") == "collector" \
            else "이 사건의 정식 스레드가 이미 있다(중복 보고서)"
        raise Reject(f"이 보고는 무효다. {why}. 정식 스레드: {slack.link(channel, official)}", post_to=thread_ts)

    def _plan_static(self, st: dict[str, Any], act: actions.Action, text: str) -> list[str]:
        key = obj(st, "key")
        out = actions.text_problems(text, act, str(key.get("workload", "")))
        reason = actions.allowed(key, act.kind, act.target.get("argo_app"))
        if reason:
            out.append(reason)
        return out

    # ================= 실제 대상 확인(R3, R4, firing) =================
    def _verify_live(self, st: dict[str, Any], act: actions.Action) -> tuple[list[str], list[str], dict[str, Any]]:
        key = obj(st, "key")
        firing, why = rules.alert_firing(self.d.kube.alerts(
            {"incidentops": "true", "fault_class": str(key.get("fault_class")), "namespace": str(key.get("namespace")),
             "workload": str(key.get("workload"))}), st)
        problems = [] if firing else ["R2-3: " + why]
        if act.kind == "pod_delete":
            k = self.d.kube
            pod = k.get_pod(act.target["pod"])
            rs = dep = None
            pods: list[dict[str, Any]] = []
            if pod is not None:
                ref = rules.controller_ref(pod)
                if ref and ref.get("kind") == "ReplicaSet" and ref.get("name"):
                    rs = k.get_replicaset(str(ref["name"]))
                    dref = rules.controller_ref(rs)
                    if dref and dref.get("kind") == "Deployment" and dref.get("name"):
                        dep = k.get_deployment(str(dref["name"]))
                pods = k.list_pods()
            p, warnings, info = rules.pod_problems(pod, rs, dep, act.target, key, pods)
            return problems + p, warnings, info
        gh = self.d.github
        n, head, app = int(act.target["pr"]), act.target["head_sha"], act.target["argo_app"]
        pr = gh.pull(n)
        main_sha = gh.branch_sha(config.BASE_BRANCH)
        cmp = gh.compare(main_sha, head)
        files = gh.files(n)
        tree = gh.tree(head)
        runs = gh.check_runs(head, config.CHECK_RENDER)
        p, info = rules.pr_problems(self.cfg, key, act.target, pr, files, tree, runs)
        p += rules.base_problems(main_sha, cmp)
        path = config.EDITABLE_FILE.get(app)
        base_t = head_t = None
        if path and [str(f.get("filename")) for f in files] == [path]:
            base_t, head_t = gh.content(path, main_sha), gh.content(path, head)
        rel, changes = manifests.relation(key, app, files, base_t, head_t)
        info.update(main_sha=main_sha, changes=changes)
        return problems + p + rel, [], info

    def _post_confirm(self, channel: str, root: str, inc: str, st: dict[str, Any], plan: dict[str, Any]) -> str:
        a: actions.Action = plan["action"]
        t, shown = a.target, plan["shown"]
        wl = str(obj(st, "key").get("workload", ""))
        lines = [f"[승인 대상 확인] {inc} · 승인 실행 Lambda 가 직접 확인한 실제 대상이다."]
        if a.kind == "pod_delete":
            lines += [
                "- 조치: Pod 삭제 1건(UID 조건부)",
                f"- Pod: {config.TARGET_NAMESPACE}/{t['pod']} (UID {t['uid']})",
                f"- 소유(실제 조회): ReplicaSet {shown['replicaset']} (UID {shown['replicaset_uid']}) -> "
                f"Deployment {shown['deployment']} (UID {shown['deployment_uid']})",
                f"- 현재 상태: Ready {'예' if shown['ready'] else '아니오'} · 지금 사유 {', '.join(shown['reasons']) or '-'} · "
                f"이전 종료 사유 {', '.join(shown['past']) or '-'} · 재시작 {shown['restarts']}회",
                f"- 같은 Deployment 의 다른 Ready Pod: {shown['ready_others']}개",
            ]
        else:
            files = shown["files"]
            more = f" 외 {len(files) - 10}개" if len(files) > 10 else ""
            lines += [
                "- 조치: Config PR 병합",
                f"- PR: #{t['pr']} {esc(shown['title'], 120)} (작성자 {esc(shown['author'], 60)}, base {esc(shown['base'], 40)})",
                f"- head SHA: {t['head_sha'][:12]} · diff 해시: {t['diff_hash'][:12]} · Argo 앱: {t['argo_app']}",
                f"- 변경 파일 {len(files)}개(+{shown['additions']} -{shown['deletions']}): " +
                ", ".join(esc(f, 120) for f in files[:10]) + more,
                "- 확인한 변경(매니페스트 대조): " + ("; ".join(esc(c, 120) for c in shown["changes"][:6]) or "-"),
                f"- base: main {shown['main_sha'][:12]} 을 포함(최신) · check-render: 성공(head SHA 기준 최신 실행)",
            ]
        lines.append("- 알림: Alertmanager 에서 firing 확인(startsAt 이 사건의 현재 발생 기록과 같다)")
        lines += [f"- 주의: {w}" for w in plan["warnings"]]
        lines.append(f"- 조치 식별자 {a.action_id[:12]} · 조치안 버전 {plan['plan_id'][:12]}")
        lines.append(f"승인하려면 이 스레드에 `{wl} 승인` 을 그대로 입력한다({self.cfg.approval_window_seconds // 60}분 안, 승인자만). "
                     "이 메시지보다 앞선 승인은 쓰지 않는다. 조치안이 바뀌면 다시 승인해야 한다.")
        try:
            return self.d.slack.post(channel, root, "\n".join(lines))
        except SlackError as e:
            self._log("confirm_post_failed", error=mask.err(e))
            return ""

    # ================= execute =================
    def execute(self, channel: str, thread_ts: str) -> dict[str, Any]:
        """실행하지 않고 끝나면(거부, 조회 실패) 그 사실을 actions/attempts/ 에 남긴다. 남기지 못해도 결과는 바뀌지 않는다."""
        att = audit.Attempt()
        try:
            return self._execute(channel, thread_ts, att)
        except Reject as e:
            if not e.retry:
                self._not_executed(att, e.code, e.reason)
            raise
        except (Unavailable, SlackError, GitHubError, KubeError, Gone) as e:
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
        if plan.get("action_id") != aid or plan.get("message_ts") != pa.get("message_ts") or not plan.get("confirm_ts") \
                or plan.get("thread_ts") != thread_ts:
            raise Reject("등록 기록이 맞지 않는다(조치안을 다시 등록해야 한다)", post_to=thread_ts)
        act = actions.Action(str(pa.get("kind")), {k: str(v) for k, v in (pa.get("target") or {}).items()}, aid)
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
        base_rec = {**base_rec, **self._audit_fields(st, plan, act, str(approval["ts"]))}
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
        link = slack.link(channel, str(approval["ts"]))
        # executed_at 은 실행 요청 직전 시각이다. Collector 는 이 시각 뒤에 만들어진 Pod 를 새 Pod 로 본다
        # (삭제 직후 ReplicaSet 이 바로 새 Pod 를 만들므로 끝난 시각을 쓰면 새 Pod 를 놓친다).
        started_at = timeutil.iso(self.d.now())
        trace = Trace(self.ex, self.d.now)
        outcome = self._pod_delete(act, trace) if act.kind == "pod_delete" else \
            self._pr_merge(act, inc, user, link, str(pre_info.get("main_sha") or ""), trace)
        outcome.warnings = warnings + outcome.warnings
        rec_full = {**base_rec, "started_at": started_at, "status": outcome.status, "detail": outcome.detail, "finished_at": timeutil.iso(self.d.now()),
                    "result_code": outcome.code, "api_calls": trace.calls,
                    "merge_sha": outcome.merge_sha, "pod_uid": outcome.pod_uid, "argo_app": act.target.get("argo_app", ""),
                    "warnings": outcome.warnings}
        if act.kind == "pr_merge":
            rec_full["approval_status"] = audit.approval_status(trace.calls)
        return self._finish(channel, thread_ts, skey, inc, rec_full, etag)

    def _audit_fields(self, st: dict[str, Any], plan: dict[str, Any], act: actions.Action, approval_ts: str) -> dict[str, Any]:
        """실행 기록에 더하는 연결 정보: 조사, 승인한 조치안, Lambda 실행, 보내려는 요청(아직 보내지 않았다)."""
        t = act.target
        if act.kind == "pod_delete":
            planned = [delete_call(t["pod"], t["uid"])]
        else:
            repo = self.cfg.github_repo
            planned = [status_call(repo, t["head_sha"], "success"), merge_call(repo, int(t["pr"]), t["head_sha"])]
        kiro = obj(obj(st, "event_handler"), "kiro_request")
        return {
            "record_version": audit.RECORD_VERSION,
            "trace": {"task_id": st.get("task_id"), "match_method": st.get("match_method"), "evidence_prefix": st.get("prefix"),
                      "report_request_id": obj(st, "report").get("request_id"), "ssm_command_id": kiro.get("command_id")},
            "approved": {"message_ts": plan.get("message_ts"), "message_sha256": plan.get("message_sha256"),
                         "confirm_ts": plan.get("confirm_ts"), "approved_at": timeutil.iso(ts_time(approval_ts))},
            "executor": self.ex.record(), "planned_calls": planned, "api_calls": None, "result_code": None}

    def _thread_approvals(self, channel: str, thread_ts: str, st: dict[str, Any], inc: str,
                          act: actions.Action) -> list[dict[str, Any]]:
        """스레드를 다시 읽어 조치안·확인 메시지가 그대로인지 보고, 그 뒤의 유효한 승인(유효 시간 안, 오래된 순)을 돌려준다."""
        pa, plan, key = obj(st, "pending_action"), obj(obj(st, "approval_executor"), "plan"), obj(st, "key")
        msgs = self.d.slack.thread(channel, thread_ts)
        by_ts = {str(m.get("ts")): m for m in msgs}
        pm = by_ts.get(str(pa.get("message_ts")))
        if pm is None or pm.get("subtype") not in (None, "", "bot_message") or pm.get("bot_id") != self.cfg.kiro_bot_id:
            raise Reject("등록된 조치안 메시지가 없어졌다(삭제됨). 승인을 쓰지 않는다", post_to=thread_ts, code="plan_changed")
        ptext = str(pm.get("text") or "")
        if pm.get("edited") or actions.sha256(ptext) != plan.get("message_sha256"):
            raise Reject("등록 뒤 조치안 메시지가 수정됐다. 승인을 쓰지 않는다", post_to=thread_ts, code="plan_changed")
        try:
            again = actions.parse(ptext, inc)
        except actions.BlockError:
            again = None
        if again is None or again.action_id != act.action_id or again.target != act.target:
            raise Reject("조치안 메시지와 등록된 조치가 다르다", post_to=thread_ts, code="plan_changed")
        cm = by_ts.get(str(plan.get("confirm_ts")))
        if cm is None or cm.get("subtype") not in (None, "", "bot_message") or not cm.get("bot_id") or cm.get("edited"):
            raise Reject("승인 대상 확인 메시지가 없어졌거나 바뀌었다. 조치안을 다시 등록해야 한다", post_to=thread_ts, code="plan_changed")
        if rules.newer_plans(msgs, str(pa["message_ts"]), self.cfg.kiro_bot_id):
            raise Reject("등록된 조치안 뒤에 새 조치안이 올라왔다. 새 조치안을 등록하고 다시 승인해야 한다", post_to=thread_ts, code="plan_changed")
        after = max(str(pa["message_ts"]), str(plan["confirm_ts"]), key=ts_key)
        cands, why = rules.approvals(msgs, after, str(key.get("workload", "")), self.cfg.approvers)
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
        except (Unavailable, SlackError, GitHubError, KubeError, Gone, ValueError) as e:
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
        body = {"incident_id": inc, "state_key": skey, "channel": channel, "thread_ts": root,
                "created_at": timeutil.iso(self.d.now())}
        try:
            self.d.store.put(index_key(channel, root), _json(body), if_none_match=True)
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

    def _pr_merge(self, act: actions.Action, inc: str, user: str, link: str, main_sha: str, trace: Trace) -> Outcome:
        n, head = int(act.target["pr"]), act.target["head_sha"]
        gh = self.d.github
        desc = f"Slack 승인 {user} · 조치 {act.action_id[:12]}"
        try:
            r = gh.set_status(head, "success", config.APPROVAL_CONTEXT, desc, link, trace)
            if r.status >= 500:  # 서버 오류: 기록됐을 수도 있으므로 회수한다
                return self._revoked(act, Outcome("failed", f"승인 상태 기록 실패 HTTP {r.status}(병합하지 않음)", "approval_status_failed"), trace)
            if r.status != 201:
                return Outcome("failed", f"승인 상태 기록 실패 HTTP {r.status}(병합하지 않음)", "approval_status_failed")
        except http.NotSent as e:
            return Outcome("failed", f"승인 상태를 기록하지 못했다({e}). 병합하지 않음", "not_sent")
        except http.Uncertain:
            pass  # 기록됐는지 모른다. 아래 병합 직전 재확인에서 상태 목록을 읽어 확인한다
        why = self._premerge(act, main_sha)
        if why:
            return self._revoked(act, Outcome("failed", f"병합 직전 재확인 실패: {why}. 병합하지 않았다", "precheck_failed"), trace)
        try:
            r = gh.merge(n, head, f"IncidentOps 승인 병합: {inc} PR #{n} (조치 {act.action_id[:12]})", trace)
        except http.NotSent as e:
            return self._revoked(act, Outcome("failed", f"병합 요청을 보내지 못했다({e})", "not_sent"), trace)
        except http.Uncertain as e:
            return self._confirm_merge(act, f"병합 응답 없음({e})", trace)
        data = r.json()
        data = data if isinstance(data, dict) else {}
        if r.status == 200 and data.get("merged") is True and isinstance(data.get("sha"), str):
            out = Outcome("executed", "PR 병합 성공", "ok", merge_sha=data["sha"])
            out.warnings += self._after_merge(n)
            return out
        if r.status >= 500:
            return self._confirm_merge(act, f"병합 응답 HTTP {r.status}", trace)
        if r.status == 409:
            return self._revoked(act, Outcome("external", "head 가 바뀌어 병합되지 않았다(외부에서 새 커밋)", "target_replaced"), trace)
        return self._revoked(act, Outcome("failed", f"병합 거부 HTTP {r.status}(405 병합 불가 등)", "api_rejected"), trace)

    def _premerge(self, act: actions.Action, main_sha: str) -> str:
        """병합 요청 직전 재확인. 빈 문자열이면 통과. PR·main·승인 상태 중 하나라도 검증 때와 다르면 병합하지 않는다."""
        gh, head = self.d.github, act.target["head_sha"]
        try:
            pr = gh.pull(int(act.target["pr"]))
            if pr.get("state") != "open" or pr.get("merged") or (pr.get("head") or {}).get("sha") != head \
                    or (pr.get("base") or {}).get("ref") != config.BASE_BRANCH:
                return "PR 의 상태·head·base 가 검증 때와 다르다"
            if pr.get("mergeable") is False:
                return "PR 이 병합할 수 없는 상태가 됐다"
            if not main_sha or gh.branch_sha(config.BASE_BRANCH) != main_sha:
                return "검증 뒤 main 이 바뀌었다"
            login = gh.app_login()
            cur = next((x for x in gh.statuses(head) if x.get("context") == config.APPROVAL_CONTEXT), None)
            if cur is None or cur.get("state") != "success" or (cur.get("creator") or {}).get("login") != login \
                    or act.action_id[:12] not in str(cur.get("description") or ""):
                return "승인 상태(incidentops/approval)의 최신 값이 이 실행이 기록한 success 가 아니다"
        except GitHubError as e:
            return f"확인 조회 실패({mask.cut(str(e), 120)})"
        return ""

    def _confirm_merge(self, act: actions.Action, why: str, trace: Trace) -> Outcome:
        """결과를 모를 때 PR 을 읽어 관찰한다(다시 병합하지 않는다).

        - 병합됨 + 병합 주체가 이 App + head 가 조치안 SHA: Lambda 가 병합한 것으로 확정(executed)
        - 병합됨 + 다른 주체: external
        - 아직 병합되지 않음: 요청이 늦게 처리될 수 있으므로 실패로 확정하지 않는다(uncertain). 승인 상태는 회수한다.
        """
        try:
            pr = self.d.github.pull(int(act.target["pr"]))
        except GitHubError as e:
            return self._revoked(act, Outcome("uncertain", f"{why}. 확인 조회도 실패({mask.cut(str(e), 120)})", "unknown"), trace)
        if pr.get("merged") is True:
            sha = pr.get("merge_commit_sha") if isinstance(pr.get("merge_commit_sha"), str) else ""
            try:
                login = self.d.github.app_login()
            except GitHubError:
                return Outcome("uncertain", f"{why}. PR 이 병합됐지만 병합 주체를 확인하지 못했다", "unknown", merge_sha=sha)
            by = str((pr.get("merged_by") or {}).get("login") or "")
            if by == login and (pr.get("head") or {}).get("sha") == act.target["head_sha"] and sha:
                out = Outcome("executed", f"{why}. 확인 조회 결과 이 App 이 병합했다", "ok", merge_sha=sha)
                if (pr.get("base") or {}).get("ref") != config.BASE_BRANCH:
                    out.warnings.append("병합된 PR 의 base 가 main 이 아니다. 즉시 확인 필요")
                return out
            return Outcome("external", f"{why}. PR 이 다른 주체({mask.cut(by, 60) or '알 수 없음'})에 의해 병합됐다", "target_replaced", merge_sha=sha)
        return self._revoked(act, Outcome("uncertain", f"{why}. 아직 병합되지 않았다. 요청이 늦게 처리될 수 있어 실패로 확정하지 않는다", "unknown"), trace)

    def _revoked(self, act: actions.Action, out: Outcome, trace: Trace) -> Outcome:
        """병합하지 못했거나 결과를 모를 때 승인 상태(success)를 failure 로 덮어 다른 주체가 그 상태로 병합하지 못하게 한다."""
        try:
            r = self.d.github.set_status(act.target["head_sha"], "failure", config.APPROVAL_CONTEXT,
                                         "승인 소비됨: 병합하지 않음(다시 승인 필요)", None, trace)
            if r.status == 201:
                return out
        except http.TransportError:
            pass
        self._log("approval_revoke_failed", action=act.action_id[:12])
        out.warnings.append("승인 상태(success)를 회수하지 못했다. GitHub 에서 incidentops/approval 상태를 확인해야 한다")
        return out

    def _after_merge(self, n: int) -> list[str]:
        try:
            pr = self.d.github.pull(n)
        except GitHubError:
            return ["병합 뒤 PR 조회 실패(base 확인 못함)"]
        if (pr.get("base") or {}).get("ref") != config.BASE_BRANCH:
            return ["병합된 PR 의 base 가 main 이 아니다. 즉시 확인 필요"]
        return []

    # ================= 기록 =================
    def _finish(self, channel: str, thread_ts: str, skey: str, inc: str, rec: dict[str, Any], etag: str | None) -> dict[str, Any]:
        aid = rec["action_id"]
        saved, why = audit.save_result(self.d.store, action_key(inc, aid), rec, etag or "", self.d.sleep)
        if not saved:
            self._log("record_save_failed", action=aid[:12], error=why)
        state_ok = self._apply_last(skey, inc, rec)
        self._log("finished", incident=inc, action=aid[:12], status=rec["status"], code=rec.get("result_code"), record=saved, state=state_ok,
                  calls=audit.summary(rec.get("api_calls")))
        head = {"executed": "[조치 실행 성공]", "failed": "[복구 실행 실패]", "external": "[복구 대상 외부 변경]",
                "uncertain": "[복구 실행 결과 확인 필요]"}[rec["status"]]
        lines = [f"{head} {inc} · {'Pod 삭제' if rec['kind'] == 'pod_delete' else 'Config PR 병합'} · 조치 {aid[:12]}",
                 f"- 결과: {mask.cut(rec['detail'], 300)}",
                 f"- 승인: <@{rec['approval']['user']}> ({slack.link(channel, rec['approval']['ts'])})"]
        if rec.get("merge_sha"):
            lines.append(f"- merge SHA: {rec['merge_sha'][:12]} · Argo 앱: {rec.get('argo_app')}")
        lines += [f"- 주의: {w}" for w in rec.get("warnings") or []]
        if rec["status"] == "executed":
            lines.append("- 요청한 조치가 실행됐다는 뜻이다. 장애가 복구됐는지는 아직 확인 전이며, Collector 가 확인한 뒤 이 스레드에 알린다.")
        if rec["status"] == "uncertain":
            lines.append("- 자동으로 다시 실행하지 않는다. 실제 상태를 확인한 뒤 필요하면 새 조치안으로 다시 승인받는다.")
        if rec["status"] == "external":
            lines.append("- Lambda 가 실행한 복구가 아니다. 대상이 외부에서 바뀌었으므로 실제 상태를 사람이 확인한다.")
        if not saved or not state_ok:
            lines.append("- 기록 저장 일부 실패: 같은 스레드에서 다시 요청하면 실행하지 않고 기록만 맞춘다.")
        self._reply(channel, thread_ts, "\n".join(lines))
        return {"result": rec["status"], "incident_id": inc, "action_id": aid, "detail": mask.cut(rec["detail"], 200),
                "recorded": saved and state_ok}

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
                # Go LastAction 의 merge_sha·argo_app·pod_uid 는 omitempty 다. 빈 값은 쓰지 않아 두 언어의 결과를 같게 한다.
                la_new.update({k: rec[k] for k in ("merge_sha", "argo_app", "pod_uid") if rec.get(k)})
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
                    **{k: rec[k] for k in ("result_code", "finished_at", "started_at", "api_calls", "approval_status") if k in rec}}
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
            trace = Trace(self.ex, self.d.now)  # 이 요청이 하는 일(승인 상태 회수)만 적는다. 이전 실행의 요청은 추측하지 않는다
            if known is not None:
                # 실행 결과는 상태(approval_executor.last)에 남았고 실행 기록 갱신만 실패했다: 다시 조회하지 않고 그 결과로 맞춘다
                out = Outcome(known["status"], "실행 기록 복구: 사건 상태에 남은 결과를 옮겼다", str(known.get("result_code") or "unknown"), merge_sha=str(known.get("merge_sha") or ""),
                              pod_uid=str(known.get("pod_uid") or ""))
            else:
                why = "이전 실행이 결과를 기록하기 전에 중단됐다"
                out = self._confirm_pod(act, why) if act.kind == "pod_delete" else self._confirm_merge(act, why, trace)
            at = timeutil.iso(self.d.now())
            rec.update({k: known[k] for k in ("started_at", "approval_status") if known and known.get(k)})
            if known is None and act.kind == "pr_merge":
                rec["approval_status"] = {**audit.approval_status(trace.calls), "recorded": "unknown"}
            rec.update({"status": out.status, "detail": out.detail, "finished_at": (known or {}).get("finished_at") or at,
                        "result_code": out.code, "api_calls": (known or {}).get("api_calls"),
                        "repair": {"request_id": self.ex.request_id, "at": at, "source": "state" if known else "read_check",
                                   "api_calls": trace.calls},
                        "merge_sha": out.merge_sha, "pod_uid": out.pod_uid, "argo_app": act.target.get("argo_app", ""),
                        "warnings": out.warnings, "repaired": True})
            return self._finish(channel, thread_ts, skey, inc, rec, got[1])
        ok = self._apply_last(skey, inc, rec)
        self._reply(channel, thread_ts, f"[이미 처리한 조치] {inc} · 조치 {aid[:12]} 는 이미 처리됐다(결과: {rec.get('status')}). "
                    "다시 실행하지 않는다." + ("" if ok else " 상태 기록 갱신 실패"))
        return {"result": "previous", "incident_id": inc, "action_id": aid, "status": rec.get("status")}

    def _recorded_result(self, skey: str, aid: str) -> dict[str, Any] | None:
        """상태에 이 조치의 최종 결과가 남아 있으면 {status, 감사 정보, merge_sha, pod_uid}."""
        try:
            got = self.d.store.get(skey)
            st = decode(got[0]) if got else {}
        except (Unavailable, ValueError):
            return None
        last, la = obj(obj(st, "approval_executor"), "last"), obj(st, "last_action")
        if last.get("action_id") != aid or last.get("status") not in ("executed", "failed", "external", "uncertain"):
            return None
        return {**{k: last.get(k) for k in ("status", "result_code", "finished_at", "started_at", "api_calls", "approval_status")}, **({k: la.get(k) for k in ("merge_sha", "pod_uid")} if la.get("action_id") == aid else {})}

    # ================= 공통 =================
    def _reply(self, channel: str, thread_ts: str, text: str) -> None:
        try:
            self.d.slack.post(channel, thread_ts, text)
        except SlackError as e:
            self._log("slack_post_failed", error=mask.err(e))

    def _log(self, event: str, calls: list[dict[str, Any]] | None = None, **kw: Any) -> None:
        # request_id·api_calls 는 형식을 확인한 식별자뿐이라 마스킹하지 않는다(UUID 의 숫자 12자리가 계정 ID 로 가려지면 대조할 수 없다)
        ids = {"request_id": self.ex.request_id} if self.ex.request_id else {}
        extra = {"api_calls": calls} if event == "finished" else {}
        log.info(json.dumps({"event": event, **ids, **{k: mask.value(v) for k, v in kw.items()}, **extra}, ensure_ascii=False))
