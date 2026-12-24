"""L4 가 넘긴 사건을 독립적으로 다시 검증하고 Draft PR 을 만든다.

L4·Agent 의 말을 믿지 않는다: 상태, 조사 요약, 증거, Git 이력, main 의 현재 값을 직접 읽는다.
하나라도 확인하지 못하면 PR 을 만들지 않는다. 같은 사건에서는 PR 을 한 번만 시도한다(실패해도 자동으로 다시 만들지 않는다).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from approver import directive, http, mask, report, timeutil
from approver.state import decode, obj
from approver.store import Unavailable

from . import audit, common, manifest, metrics
from .common import Deps, emit, update_state
from .config import Config, Target
from .github import BRANCH_PREFIX, GitHubError

FIELD = "resources.limits.memory"
MAX_EVIDENCE_BYTES = 2_000_000


class Refused(Exception):
    def __init__(self, *reasons: str) -> None:
        super().__init__("; ".join(reasons))
        self.reasons = list(reasons)


def _last_change(gh: Any, t: Target, head: str) -> dict[str, Any]:
    """head 시점의 limit 값과, 그 값을 만든 커밋·직전 값·직전 값을 만든 커밋."""
    commits = gh.commits(t.path, head)
    values: list[str] = []
    cause = good = None
    for i, c in enumerate(commits):
        got = gh.content(t.path, str(c["sha"]))
        if got is None:
            break
        values.append(manifest.read(got[0], t.deployment, t.container)[0])
        if cause is None and values[i] != values[0]:
            cause = i - 1
        elif cause is not None and values[i] != values[cause + 1]:
            good = i - 1
            break
    if cause is None:
        raise Refused("Git 이력에서 limits.memory 를 바꾼 커밋을 찾지 못했다")
    good = len(values) - 1 if good is None else good
    info = lambda c: {"sha": str(c["sha"]), "at": str(((c.get("commit") or {}).get("committer") or {}).get("date") or ""),
                      "title": mask.cut(str((c.get("commit") or {}).get("message") or "").split("\n")[0], 120)}
    return {"current": values[0], "previous": values[cause + 1], "cause_commit": info(commits[cause]),
            "good_commit": info(commits[good])}


class Proposer:
    def __init__(self, cfg: Config, deps: Deps) -> None:
        self.cfg, self.d = cfg, deps
        self.audit = audit.Audit(deps.store, deps.now, deps.run)

    def run(self, event: dict[str, Any]) -> dict[str, Any]:
        inc, skey, task = (str(event.get(k) or "") for k in ("incident_id", "state_key", "task_id"))
        if not (inc.startswith("INC-") and inc[4:].isdigit() and skey.startswith("state/open/") and ".." not in skey):
            return {"result": "invalid"}
        got = self.d.store.get(skey)
        st = decode(got[0]) if got else {}
        if st.get("incident_id") != inc:
            self.audit.event(inc, "refused", reasons=["사건 상태가 없거나 새 사건으로 바뀌었다"])
            return {"result": "refused"}
        if isinstance(st.get("config_pr"), dict) or self.d.store.get(audit.claim_key(inc)) is not None:
            self.audit.event(inc, "duplicate", task_id=task)
            return {"result": "duplicate"}
        gh = self.d.github()
        try:
            return self._propose(gh, st, skey, inc, task)
        except (Refused, manifest.ManifestError, GitHubError) as e:
            reasons = e.reasons if isinstance(e, Refused) else [mask.err(e)]
            self.audit.event(inc, "refused", reasons=reasons, task_id=task, github=gh.trace)
            update_state(self.d, self.cfg, skey, inc, {"status": "refused", "reasons": reasons},
                         notice="config_pr_refused", detail="; ".join(reasons))
            emit("PR 생성 거절", incident=inc, reasons=reasons)
            return {"result": "refused", "reasons": reasons}

    def _gate(self, st: dict[str, Any], inc: str, task: str) -> tuple[Target, str, str]:
        key = obj(st, "key")
        t = self.cfg.targets.get(str(key.get("workload", "")))
        if st.get("status") != "open":
            raise Refused("사건이 이미 해소됐다")
        if st.get("reopen_count") != 0:
            raise Refused("재발한 사건이다(조사가 현재 발생의 것이 아니다)")
        if key.get("fault_class") != "oom" or t is None:
            raise Refused("자동 PR 대상이 아닌 장애 종류 또는 workload 다")
        if st.get("task_id") != task or not task:
            raise Refused("사건에 연결된 조사와 다르다")
        if obj(st, "thread").get("status") != "posted":
            raise Refused("사건 Slack 스레드가 없어 결과를 알릴 수 없다")
        prefix = str(st.get("prefix") or "")
        if not (prefix.startswith("incidents/") and prefix.endswith(f"/{inc}/")) or ".." in prefix:
            raise Refused("증거 위치 형식 오류")
        files = {}
        for name in (f"agent/{task}/investigation_summary.md", "evidence/config_history.json"):
            got = self.d.store.get(prefix + name)
            if got is None or len(got[0]) > MAX_EVIDENCE_BYTES:
                raise Refused(f"{name.rsplit('/', 1)[-1]} 를 읽을 수 없다")
            files[name] = got[0].decode("utf-8", "replace")
        summary, raw = files.values()
        if directive.scan({"summary": summary}, evidence=False) or directive.scan({"config_history.json": raw}, evidence=True):
            raise Refused("조사 자료에 지시문 형태의 글이 있다")
        container, why = directive.config_candidate(summary, key)
        if why:
            raise Refused(why)
        if container != t.container:
            raise Refused("조사가 지목한 container 가 허용 대상과 다르다")
        return t, summary, raw

    def _propose(self, gh: Any, st: dict[str, Any], skey: str, inc: str, task: str) -> dict[str, Any]:
        t, summary, raw = self._gate(st, inc, task)
        now = self.d.now()
        head = gh.branch_sha(self.cfg.base_branch)
        change = _last_change(gh, t, head)
        current, previous = change["current"], change["previous"]
        _, request = manifest.read(gh.content(t.path, head)[0], t.deployment, t.container)  # type: ignore[index]
        bad, good = manifest.quantity(current), manifest.quantity(previous)
        cause_at = timeutil.parse(change["cause_commit"]["at"])
        problems = []
        if not bad < good:
            problems.append("최근 변경이 limit 감소가 아니다")
        if good > t.max_bytes or (request and good < manifest.quantity(request)):
            problems.append("직전 값이 허용 범위(request 이상, 상한 이하)를 벗어난다")
        if cause_at is None or (now - cause_at).total_seconds() > self.cfg.cause_window_seconds:
            problems.append("limit 을 낮춘 커밋이 최근 변경이 아니다")
        try:
            history = json.loads(raw)
        except ValueError:
            history = None
        verdict = metrics.judge(history, t.container, bad, good, cause_at.timestamp() if cause_at else 0,
                                self.cfg.healthy_seconds, self.cfg.leak_ratio)
        problems += verdict.problems
        if problems:
            raise Refused(*problems)

        aid = hashlib.sha256("|".join([inc, "config_pr", t.path, current, previous, change["cause_commit"]["sha"]]).encode()).hexdigest()
        branch = f"{BRANCH_PREFIX}{inc}-{aid[:8]}"
        lock = audit.target_key(t.path, f"{t.deployment}/{t.container}/{FIELD}")
        if not self.audit.create(audit.claim_key(inc), {"incident_id": inc, "action_id": aid, "at": timeutil.iso(now)}):
            self.audit.event(inc, "duplicate", task_id=task)
            return {"result": "duplicate"}
        holder = self.audit.lock(lock, {"incident_id": inc, "action_id": aid, "state_key": skey, "claimed_at": timeutil.iso(now)})
        if holder:
            raise Refused(f"같은 설정을 바꾸는 PR 이 이미 진행 중이다({holder})")

        diagnosis = obj(obj(st, "approval_executor"), "diagnosis") or report.diagnose(summary)
        record = {"record_version": 1, "incident_id": inc, "action_id": aid, "state_key": skey, "task_id": task,
                  "status": "creating", "created_at": timeutil.iso(now), "lock": lock, "occurrence": 0,
                  "diagnosis": diagnosis, "prefix": str(st.get("prefix")), "evidence": [str(st.get("prefix")) + "evidence/config_history.json",
                                                       f"{st.get('prefix')}agent/{task}/investigation_summary.md"],
                  "verification": verdict.basis, "cause_commit": change["cause_commit"], "good_commit": change["good_commit"],
                  "repo": self.cfg.repo, "path": t.path, "deployment": t.deployment, "container": t.container, "field": FIELD,
                  "from": current, "to": previous, "argo_app": t.argo_app, "base_sha": head, "branch": branch,
                  "lambda": self.d.run, "notified": []}
        rkey = audit.record_key(inc, aid)
        self.audit.create(rkey, record)
        public = {k: record[k] for k in ("action_id", "status", "path", "deployment", "container", "from", "to", "argo_app",
                                         "base_sha", "branch", "cause_commit", "good_commit", "verification")}
        if not update_state(self.d, self.cfg, skey, inc, public):
            self.audit.release(lock, inc)
            raise Unavailable("사건 상태를 쓰지 못해 PR 을 만들지 않았다")
        return self._create(gh, t, record, rkey, head)

    def _create(self, gh: Any, t: Target, rec: dict[str, Any], rkey: str, head: str) -> dict[str, Any]:
        inc, skey, branch = rec["incident_id"], rec["state_key"], rec["branch"]
        step = "verify"
        try:
            # 생성 직전 main 을 다시 읽는다. 다른 파일만 바뀌었으면 새 head 에서 만든다
            latest = gh.branch_sha(self.cfg.base_branch)
            if latest != head:
                again = _last_change(gh, t, latest)
                if (again["current"], again["cause_commit"]["sha"]) != (rec["from"], rec["cause_commit"]["sha"]):
                    raise Refused("PR 을 만드는 동안 main 의 대상 설정이 바뀌었다")
                head = latest
            text, blob = gh.content(t.path, head)
            edited = manifest.replace(text, t.deployment, t.container, rec["from"], rec["to"])
            step = "branch"
            gh.create_branch(branch, head)
            step = "commit"
            message = (f"fix: {t.deployment} memory limit 을 {rec['to']} 로 복원 ({inc})\n\n"
                       f"IncidentOps-From: {rec['from']}\nIncidentOps-To: {rec['to']}")
            commit = gh.commit_file(branch, t.path, edited, blob, message)
            step = "pull"
            title = f"[{inc}] {t.deployment} memory limit 복원 {rec['from']} -> {rec['to']}"
            pr = gh.create_draft_pull(branch, self.cfg.base_branch, title, pr_body(rec))
        except Refused as e:
            return self._end(gh, rec, rkey, "stale", "config_pr_refused", e.reasons)
        except http.Uncertain as e:
            self.audit.update(rkey, lambda r: r.update({"status": "uncertain", "uncertain_step": step, "base_sha": head}))
            self.audit.event(inc, "uncertain", step=step, error=mask.err(e), github=gh.trace)
            update_state(self.d, self.cfg, skey, inc, {"status": "uncertain"}, notice="config_pr_uncertain", detail=f"단계: {step}")
            return {"result": "uncertain", "step": step}
        except (http.NotSent, GitHubError, manifest.ManifestError) as e:
            return self._end(gh, rec, rkey, "failed", "config_pr_failed", [f"{step}: {mask.err(e)}"])
        opened = {"status": "open", "number": pr["number"], "url": str(pr.get("html_url") or ""), "head_sha": commit,
                  "base_sha": head, "title": title, "draft": bool(pr.get("draft")), "opened_at": timeutil.iso(self.d.now()),
                  "author": str((pr.get("user") or {}).get("login") or ""),
                  "diff": diff(text, edited, t.path)}
        self.audit.update(rkey, lambda r: r.update(opened))
        self.audit.event(inc, "opened", number=opened["number"], url=opened["url"], head_sha=commit, base_sha=head,
                         diff_sha256=hashlib.sha256(opened["diff"].encode()).hexdigest(), author=opened["author"], github=gh.trace)
        update_state(self.d, self.cfg, skey, inc, opened, notice="config_pr_opened")
        emit("Draft PR 생성", incident=inc, number=opened["number"])
        return {"result": "opened", "number": opened["number"]}

    def _end(self, gh: Any, rec: dict[str, Any], rkey: str, status: str, kind: str, reasons: list[str]) -> dict[str, Any]:
        inc = rec["incident_id"]
        self.audit.update(rkey, lambda r: r.update({"status": status, "reasons": reasons}))
        self.audit.event(inc, status, reasons=reasons, github=gh.trace)
        update_state(self.d, self.cfg, rec["state_key"], inc, {"status": status, "reasons": reasons}, notice=kind,
                     detail="; ".join(reasons))
        self.audit.release(rec["lock"], inc)
        return {"result": status, "reasons": reasons}


def diff(old: str, new: str, path: str) -> str:
    """바뀐 줄만(한 줄). 표시·감사용."""
    pairs = [(a, b) for a, b in zip(old.splitlines(), new.splitlines()) if a != b]
    return "\n".join([f"--- a/{path}", f"+++ b/{path}", *[f"-{a}\n+{b}" for a, b in pairs]])


def pr_body(rec: dict[str, Any]) -> str:
    """공개 저장소에 올라가는 글. 계정 ID·내부 주소·저장 위치·Slack 식별자를 넣지 않는다."""
    v = rec["verification"]
    cause = mask.cut(report.clean(rec["diagnosis"].get("cause") or "확인 못 함", 200), 200)
    return mask.text("\n".join([
        f"## {rec['incident_id']}: OOMKilled — memory limit 직전 값 복원",
        "",
        "IncidentOps 가 만든 Draft PR 입니다. **자동으로 병합되지 않습니다.** 병합해도 복구가 보장되지는 않습니다.",
        "",
        f"- 대상: `{rec['path']}` · `{rec['deployment']}/{rec['container']}` · `{rec['field']}`",
        f"- 변경: `{rec['from']}` → `{rec['to']}`",
        f"- 원인 커밋: {rec['cause_commit']['sha'][:12]} ({rec['cause_commit']['title']})",
        f"- 직전 값 커밋: {rec['good_commit']['sha'][:12]}",
        f"- 직전 값 운영 확인: {v['healthy_seconds'] // 60}분, 최대 사용량 {v['healthy_peak_bytes'] // 1024**2}Mi, OOM {v['healthy_oom']}회",
        f"- DevOps Agent 의견(참고용): {cause}",
        "",
        "### 검토",
        "1. Files changed 에서 한 줄만 바뀌는지 확인합니다.",
        "2. Ready for review 를 누르고, 필요하면 Update branch 로 최신 main 을 반영합니다.",
        "3. `pr-check` 가 통과한 것을 확인하고 병합합니다. 실패하면 병합하지 않습니다.",
    ]))
