"""③ 검사·게시: AI 답변 검사 → 사건 재확인 → (필요하면) PR → Slack 보고서 한 번 게시 → L5 등록.

여기서 하는 외부 변경은 GitHub 브랜치·커밋·PR, Slack 게시, L5 register_report 뿐이다. 각각 기록하고, 결과를 모르면 다시 하지 않는다.
"""

from __future__ import annotations

import json
import time
from types import SimpleNamespace
from typing import Any, Callable

from approver import actions, config, manifests, rules, timeutil
from approver.github import GitHubError
from approver.kube import KubeError
from approver.state import obj

from . import audit, draft, incident, policy, report
from .audit import Trail
from .clients import CallError
from .incident import Stop
from .prepare import command_id
from .settings import Paths, Settings, read_json, write_json

CHECK_WAIT = 480  # check-render 를 기다리는 시간(초) [가정]
CHECK_EVERY = 15
Plan = dict[str, Any]
# 실패 종류별 멈춤 사유(launch.status_of). 모두 보고서·조치안을 만들지 않는다
STOPS = {
    "tool_approval": "AI 가 도구 승인을 요청해 kiro-cli 가 멈췄다(자동 승인 꺼짐). 이 Agent 에는 도구가 없어야 한다",
    "init_failed": "AI 세션을 시작하지 못했다(초기화 실패). 질문은 모델로 가지 않았다",
    "ai_error": "AI 실행 중 kiro-cli 가 오류로 끝났다",
    "output_invalid": "AI 출력(stream-json)을 해석할 수 없다",
    "incomplete": "AI 출력이 끝나지 않았거나 답변이 잘렸다",
}


class Publisher:
    def __init__(self, s: Settings, c: Any, paths: Paths, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.s, self.c, self.p, self.sleep, self.clock = s, c, paths, sleep, clock

    def run(self, ai: dict[str, Any], stream: str) -> dict[str, Any]:
        run = read_json(self.p.current / "run.json")
        if run is None:
            raise Stop("준비된 요청이 없다")
        self.r: dict[str, Any] = run
        self.t = Trail(self.p.audit / f"{run['request_id']}.jsonl", {"incident_id": run["incident_id"], "request_id": run["request_id"]})
        mark = self.p.state / "runs" / f"{run['request_id']}.json"
        if (read_json(mark) or {}).get("step") != "prepared":
            raise Stop("이미 게시 단계를 시작한 요청이다")
        write_json(mark, {"step": "publishing", "at": timeutil.iso(timeutil.now())})
        try:
            out = self._run(ai, stream)
        except Exception as e:
            self.t.write("script", "result", check="publish", outcome="stopped", reason=str(e) if isinstance(e, (Stop, CallError)) else type(e).__name__)
            raise
        write_json(mark, {"step": "done", "at": timeutil.iso(timeutil.now()), "result": out["result"]})
        self.t.write("script", "result", check="publish", outcome=out["result"], report_ts=out["report_ts"], action_id=out.get("action_id"))
        return out

    def _run(self, ai: dict[str, Any], stream: str) -> dict[str, Any]:
        run, t = self.r, self.t
        t.write("llm", "session", **{k: ai.get(k) for k in ("agent", "exit_code", "status", "outcome", "wall_s", "systemd_result", "input",
                                                             "stdout_bytes", "stderr_tail", "diag")})
        reasons, answer = audit.check(t, self.p.hook / f"{run['request_id']}.jsonl", stream)
        status = ai.get("status")
        if status in STOPS:
            raise Stop(STOPS[status])
        if ai.get("exit_code") != 0 or status != "done":
            raise Stop(f"AI 실행이 정상으로 끝나지 않았다({status}, 종료 코드 {ai.get('exit_code')})")
        if audit.events(stream)["outcome"] != "finished":  # launch 가 done 이라고 해도 출력이 정상 종료 형식이 아니면 쓰지 않는다
            raise Stop("AI 출력이 정상 종료 형식이 아니다")
        summary = (self.p.current / "in/summary.md").read_text(encoding="utf-8")
        now = json.loads((self.p.current / "in/now.json").read_text(encoding="utf-8"))
        try:
            d = draft.parse(answer, run, summary)
        except draft.DraftError as e:
            t.write("script", "result", check="draft", outcome="rejected", reason=str(e))
            raise Stop(f"AI 답변 검사 실패: {e}") from None
        kind = d.action["kind"]
        dropped = policy.drop_forbidden_tasks(d.data, summary)
        t.write("script", "result", check="draft", outcome="accepted", assessment=d.assessment, action=kind, dropped_tasks=dropped)

        st = self._state("게시 전 사건 재확인")
        t.write("script", "result", check="link", outcome="recorded", task_id=run["task_id"], ssm_command_id=command_id(st))
        reasons += incident.not_actionable(st, run["occurrence"])
        risk = policy.risk_reasons(run, d.data, self._files_now())  # 지시문 위험은 AI 판단과 별개로 코드가 막는다
        t.write("script", "result", check="instruction", outcome="found" if risk else "none", reasons=risk)
        reasons += risk
        if d.assessment != "match":
            reasons.append("현재 상태가 조사 결과와 다르거나 근거가 부족하다")
        elif kind == "none" and run.get("config_pr_off"):
            reasons.append("Config PR 자동 생성은 꺼져 있다")

        plan: Plan | None = None
        pr_url = ""
        if kind != "none" and not reasons:
            if kind == "pod_delete":
                reasons, plan = self._pod(st, d.action, summary, d.data["root_cause_type"])
            else:
                reasons, plan, pr_url = self._config(st, d.action, summary, d.data["root_cause_type"])
            st = self._state("게시 직전 사건 재확인")  # PR 검사를 기다리는 동안 사건이 바뀔 수 있다
            late = incident.not_actionable(st, run["occurrence"])
            if late:
                reasons, plan = reasons + late, None
        if plan:
            t.write("script", "planned", kind=plan["kind"], target=plan["target"], action_id=actions.action_id(run["incident_id"], plan["kind"], plan["target"]))
        else:
            t.write("script", "result", check="action", outcome="report_only", reasons=reasons)
        resolved = st.get("status") != "open"
        text = report.render(run, d.data, now, plan=plan, reasons=reasons, resolved=resolved, pr_url=pr_url)
        return self._post(text, plan, resolved, st)

    def _files_now(self) -> dict[str, str]:
        """AI 에게 넘긴 자료 파일을 다시 읽는다(게시 직전 지시문 재검사용). 읽지 못한 파일은 검사 대상에서 빠지지 않게 표시한다."""
        out = {}
        for n in self.r.get("files", []):
            try:
                out[n] = (self.p.current / n).read_text(encoding="utf-8")
            except (OSError, ValueError):
                out[n] = "<<<IO_FILE 읽기 실패>>>"  # forged_section 규칙에 걸려 조치안을 막는다
        return out

    def _state(self, purpose: str) -> dict[str, Any]:
        st = incident.read(self.t, self.c.store, self.r["state_key"], purpose)
        bad = incident.same_request(st, self.r)
        if bad:
            raise Stop("; ".join(bad))
        return st

    # ---- 조치안 ----
    def _pod(self, st: dict[str, Any], act: dict[str, Any], summary: str, cause: str) -> tuple[list[str], Plan | None]:
        k, name, t, key = self.c.kube, act["pod"], self.t, obj(st, "key")
        objs: dict[str, Any] = {}
        try:
            objs["pod"] = t.call("eks", "get_pod", name, "삭제 대상 재확인", lambda: k.get_pod(name), note=lambda r: {"found": r is not None})
            ref = rules.controller_ref(objs["pod"]) or {}
            if ref.get("kind") == "ReplicaSet":
                objs["rs"] = t.call("eks", "get_replicaset", str(ref.get("name")), "소유 관계 확인", lambda: k.get_replicaset(str(ref.get("name"))))
                dref = rules.controller_ref(objs["rs"]) or {}
                if dref.get("kind") == "Deployment":
                    objs["dep"] = t.call("eks", "get_deployment", str(dref.get("name")), "소유 관계 확인", lambda: k.get_deployment(str(dref.get("name"))))
            objs["pods"] = t.call("eks", "list_pods", config.TARGET_NAMESPACE, "다른 Ready Pod 확인", k.list_pods)
        except KubeError:
            return ["현재 Pod 상태를 확인하지 못했다"], None
        bad, target = policy.pod_action(key, name, objs, summary, cause)
        if bad or target is None:
            return bad, None
        others = rules.pod_problems(objs["pod"], objs.get("rs"), objs.get("dep"), target, key, objs["pods"])[2]["ready_others"]
        return [], {"kind": "pod_delete", "target": target,
                    "detail": [f"Pod 삭제 1건(UID 조건부): {config.TARGET_NAMESPACE}/{name}", f"UID {target['uid']} · 현재 장애 사유 {target['reason']}",
                               f"같은 Deployment 의 다른 Ready Pod {others}개"]}

    def _config(self, st: dict[str, Any], act: dict[str, Any], summary: str, cause: str) -> tuple[list[str], Plan | None, str]:
        run, t, gh, key, main_ref = self.r, self.t, self.c.github, obj(st, "key"), config.BASE_BRANCH
        cfg = run.get("config")
        if not self.s.config_pr_enabled or not cfg:
            return ["Config PR 자동 생성은 꺼져 있다"], None, ""
        base = (self.p.current / "in/config/kustomization.yaml").read_text(encoding="utf-8")
        try:
            head_text = policy.apply_edits(base, act["config_edits"])
        except ValueError as e:
            return [str(e)], None, ""
        bad, changes = policy.config_action(key, base, head_text, summary, cause)
        t.write("script", "result", check="config_edits", outcome="rejected" if bad else "accepted", problems=bad, changes=changes)
        if bad:
            return bad, None, ""
        app, path, url = policy.argo_app(key), cfg["path"], ""
        branch = f"{gh.BRANCH}{run['incident_id']}-{run['request_id']}"
        # 공개 저장소다. 제목·본문·커밋 메시지에 AI 문장, 로그, 계정·버킷 정보를 넣지 않는다
        title = f"[IncidentOps] {run['incident_id']} {run['workload']} 설정 수정"
        body = "\n".join([f"IncidentOps {run['incident_id']} 의 복구 조치안입니다.", "", f"- 대상: {run['workload']} ({run['fault_class']})", f"- 파일: `{path}`",
                          *(f"- 변경: {x}" for x in changes), "", "Slack 에서 사람이 승인하기 전에는 병합하지 않습니다."])
        try:
            if t.call("github", "get_ref", main_ref, "기준 커밋이 그대로인지 확인", lambda: gh.branch_sha(main_ref), note=lambda r: {"sha": r}) != cfg["main_sha"]:
                return ["준비한 뒤 Config main 이 바뀌었다"], None, ""
            if t.call("github", "get_ref", branch, "같은 요청의 브랜치 확인", lambda: gh.branch_exists(branch), note=lambda r: {"found": r}):
                return ["같은 요청의 브랜치가 이미 있다"], None, ""
            t.call("github", "create_branch", branch, "수정안 브랜치 생성", lambda: gh.create_branch(branch, cfg["main_sha"]), change=True)
            head = t.call("github", "commit_file", path, "수정안 커밋", lambda: gh.commit_file(branch, path, head_text, cfg["blob_sha"], title),
                          change=True, note=lambda r: {"head_sha": r})
            pr = t.call("github", "create_pr", branch, "PR 생성", lambda: gh.create_pr(branch, main_ref, title, body), change=True,
                        note=lambda r: {"pr": r.get("number")})
            n = int(pr["number"])
            url = f"https://github.com/{self.s.github_repo}/pull/{n}"
            target, problems = self._pr_ready(key, app, path, n, head, base, str((pr.get("user") or {}).get("login") or ""))
        except (CallError, GitHubError, KeyError, TypeError, ValueError) as e:
            return [f"PR 준비 실패({str(e)[:120]})"], None, url
        if target is None:
            return problems, None, url
        return [], {"kind": "pr_merge", "target": target,
                    "detail": [f"Config PR 병합: #{n} (head {head[:7]}) {url}", f"파일 {path}", *(f"변경: {x}" for x in changes), "check-render 성공"]}, url

    def _pr_ready(self, key: dict[str, Any], app: str, path: str, n: int, head: str, base: str, login: str) -> tuple[dict[str, str] | None, list[str]]:
        """check-render 가 끝나기를 기다린 뒤, 실제 PR 을 L5 와 같은 함수로 확인한다."""
        gh, t, end = self.c.github, self.t, self.clock() + CHECK_WAIT
        view = SimpleNamespace(github_repo=self.s.github_repo, kiro_github_login=login, max_pr_files=30)
        while self.clock() < end:
            self.sleep(CHECK_EVERY)
            runs = t.call("github", "get_check_runs", head, "PR 검사 결과 확인", lambda: gh.check_runs(head, config.CHECK_RENDER), note=lambda r: {"count": len(r)})
            if not runs or any(r.get("status") != "completed" for r in runs):
                continue
            pr = t.call("github", "get_pull", f"#{n}", "PR 재확인", lambda: gh.pull(n))
            if pr.get("mergeable") is None:
                continue
            files = t.call("github", "get_files", f"#{n}", "PR 변경 파일 확인", lambda: gh.files(n), note=lambda r: {"count": len(r)})
            tree = t.call("github", "get_tree", head, "파일 모드 확인", lambda: gh.tree(head))
            main = t.call("github", "get_ref", config.BASE_BRANCH, "기준 커밋 재확인", lambda: gh.branch_sha(config.BASE_BRANCH), note=lambda r: {"sha": r})
            cmp = t.call("github", "compare", head, "기준 포함 확인", lambda: gh.compare(main, head))
            text = t.call("github", "get_content", path, "커밋된 내용 확인", lambda: gh.content(path, head))
            target = {"pr": str(n), "head_sha": head, "diff_hash": actions.diff_hash(files), "argo_app": app}
            problems = rules.pr_problems(view, key, target, pr, files, tree, runs)[0] + rules.base_problems(main, cmp) + \
                manifests.relation(key, app, files, base, text)[0]
            return (None, problems) if problems else (target, [])
        return None, ["check-render 결과를 기다리다 시간이 지났다"]

    # ---- 게시와 등록 ----
    def _post(self, text: str, plan: Plan | None, resolved: bool, st: dict[str, Any]) -> dict[str, Any]:
        run, ch = self.r, self.s.slack_channel
        for _ in range(6):
            if obj(st, "thread").get("status") != "claimed":
                break
            self.sleep(10)  # Collector 가 예외 스레드를 게시하는 중이다
            st = self._state("스레드 상태 확인")
        th = obj(st, "thread")
        if th.get("status") == "claimed":
            raise Stop("Collector 의 스레드 게시가 끝나지 않았다")
        if th.get("status") == "posted" and th.get("channel") != ch:
            raise Stop("정식 스레드의 채널이 설정과 다르다")
        thread = str(th["ts"]) if th.get("status") == "posted" else None
        ts = self._slack(text, thread)
        out: dict[str, Any] = {"incident_id": run["incident_id"], "request_id": run["request_id"], "report_ts": ts, "action_id": None}
        if resolved:
            return {**out, "result": "posted_only", "reason": "사건이 해소돼 등록하지 않았다"}
        r = self._register(ts)
        if r["result"] == "rejected" and thread is None:
            # 게시하는 사이에 Collector 가 예외 스레드를 만든 경우만 그 스레드의 답글로 한 번 더 올린다
            th = obj(self._state("등록 거부 원인 확인"), "thread")
            if th.get("status") == "posted" and th.get("channel") == ch and str(th.get("ts")) != ts:
                out["report_ts"] = ts = self._slack(text, str(th["ts"]))
                r = self._register(ts)
        if r["result"] != "registered":
            return {**out, "result": "not_registered", "reason": r.get("reason", "")}
        if plan and r.get("action_id"):
            watch = self.p.state / "watch"
            watch.mkdir(mode=0o700, exist_ok=True)
            write_json(watch / f"{run['request_id']}.json",
                       {**{k: run[k] for k in ("incident_id", "request_id", "state_key", "task_id", "key", "workload")}, "channel": ch,
                        "thread_ts": r["thread_ts"], "action_id": r["action_id"], "created_at": timeutil.iso(timeutil.now()), "handled": {}, "halted": ""})
        return {**out, "result": "registered", "thread_ts": r.get("thread_ts"), "action_id": r.get("action_id"), "problems": r.get("problems")}

    def _slack(self, text: str, thread: str | None) -> str:
        # 응답을 잃으면 다시 게시하지 않는다(중복 보고 방지). 등록되지 않은 보고서는 Collector 의 report_timeout 이 알린다
        ch = self.s.slack_channel
        return self.t.call("slack", "chat.postMessage", ch, "보고서 게시", lambda: self.c.slack.report(ch, text, thread), change=True,
                           note=lambda r: {"message_ts": r, "thread_ts": thread or r, "text": audit.digest(text)})

    def _register(self, ts: str) -> dict[str, Any]:
        payload = {"op": "register_report", "channel": self.s.slack_channel, "ts": ts}
        out: dict[str, Any] = {}
        for i in range(3):  # 같은 글을 다시 등록해도 결과가 같다(L5 가 메시지 ts 로 구분한다)
            if i:
                self.sleep(20 * i)
            try:
                out = self.t.call("lambda", "register_report", ts, "보고서 등록", lambda: self.c.approver.invoke(payload), change=True, note=l5_note)
            except CallError as e:
                out = {"result": "unknown", "reason": str(e)}
                if e.outcome == "rejected":
                    break
                continue
            if out["result"] not in ("retry", "error"):
                break
        return out


def l5_note(r: dict[str, Any]) -> dict[str, Any]:
    return {"l5_result": r.get("result"), **{k: r[k] for k in ("lambda_request_id", "action_id", "problems", "reason") if r.get(k)}}
