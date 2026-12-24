"""진행 중인 PR 을 1분마다 확인한다: 생성 결과 확정, 병합·닫힘·낡음·사람 수정·검사 실패, 병합 뒤 복구 판정 보관.

병합하지 않는다. 하는 변경은 낡은 PR 에 설명을 남기고 닫는 것뿐이다.
"""

from __future__ import annotations

from typing import Any

from approver import http, mask, timeutil
from approver.state import decode, obj
from approver.store import Unavailable

from . import audit, common, manifest
from .common import Deps, emit, update_state
from .config import Config
from .github import GitHubError

RECOVERY_FINAL = ("resolved", "persist", "unconfirmed", "superseded")


class Watcher:
    def __init__(self, cfg: Config, deps: Deps) -> None:
        self.cfg, self.d = cfg, deps
        self.audit = audit.Audit(deps.store, deps.now, deps.run)

    def run(self) -> dict[str, Any]:
        out = {"checked": 0, "errors": 0}
        gh = None
        for lock in self.d.store.list(audit.OPEN):
            try:
                got = self.audit.load(lock)
                if got is None or got[0].get("released"):
                    continue
                held = got[0]
                rkey = audit.record_key(str(held["incident_id"]), str(held["action_id"]))
                rec = self.audit.load(rkey)
                if rec is None:  # 선점 직후 중단됐다(GitHub 요청 전)
                    if self._age(held.get("claimed_at")) > self.cfg.reconcile_seconds:
                        self.audit.release(lock, held["incident_id"])
                    continue
                gh = gh or self.d.github()
                gh.trace.clear()
                out["checked"] += 1
                self._one(gh, rec[0], rkey)
            except (GitHubError, http.TransportError, Unavailable, manifest.ManifestError, KeyError, ValueError) as e:
                out["errors"] += 1
                emit("PR 확인 실패(다음 주기에 다시)", lock=lock, error=mask.err(e))
        return out

    def _age(self, ts: Any) -> float:
        t = timeutil.parse(str(ts or ""))
        return (self.d.now() - t).total_seconds() if t else float("inf")

    def _one(self, gh: Any, rec: dict[str, Any], rkey: str) -> None:
        status = rec.get("status")
        if status in ("creating", "uncertain"):
            self._reconcile(gh, rec, rkey)
        elif status == "open":
            self._open(gh, rec, rkey)
        elif status == "merged":
            self._merged(rec, rkey)
        else:
            self.audit.release(rec["lock"], rec["incident_id"])

    def _save(self, rkey: str, **changes: Any) -> None:
        self.audit.update(rkey, lambda r: r.update(changes))

    def _state(self, rec: dict[str, Any], config_pr: dict[str, Any], notice: str = "", detail: str = "", extra: Any = None) -> bool:
        return update_state(self.d, self.cfg, rec["state_key"], rec["incident_id"], config_pr, notice=notice, detail=detail, extra=extra)

    def _reconcile(self, gh: Any, rec: dict[str, Any], rkey: str) -> None:
        inc = rec["incident_id"]
        age = self._age(rec.get("created_at"))
        if rec["status"] == "creating" and age < self.cfg.reconcile_seconds:
            return  # propose 가 아직 실행 중일 수 있다
        found = gh.find_pulls(rec["branch"])
        if found:
            pr = found[0]
            opened = {"status": "open", "number": pr["number"], "url": str(pr.get("html_url") or ""),
                      "head_sha": str((pr.get("head") or {}).get("sha") or ""), "title": str(pr.get("title") or ""),
                      "draft": bool(pr.get("draft")), "author": str((pr.get("user") or {}).get("login") or ""),
                      "opened_at": str(pr.get("created_at") or timeutil.iso(self.d.now()))}
            self._save(rkey, **opened)
            self.audit.event(inc, "reconciled", number=pr["number"], url=opened["url"], github=gh.trace)
            self._state(rec, opened, notice="config_pr_opened")
        elif age >= self.cfg.reconcile_seconds:
            why = "PR 이 만들어지지 않았다(branch 가 남았을 수 있다)"
            self._save(rkey, status="failed", reasons=[why])
            self.audit.event(inc, "failed", reasons=[why], github=gh.trace)
            self._state(rec, {"status": "failed"}, notice="config_pr_failed", detail=why)
            self.audit.release(rec["lock"], inc)

    def _foreign(self, gh: Any, rec: dict[str, Any], head: str) -> list[str]:
        """App 이 아닌 사람이 PR 에 더한 커밋(main 을 합친 merge 커밋은 제외)."""
        if head == rec.get("head_sha"):
            return []
        out = []
        for c in gh.pull_commits(rec["number"]):
            login = str((c.get("author") or {}).get("login") or "")
            if len(c.get("parents") or []) < 2 and str(c.get("sha")) != rec.get("head_sha") and login != rec.get("author"):
                out.append(str(c.get("sha")))
        return out

    def _value(self, gh: Any, rec: dict[str, Any], ref: str) -> str:
        got = gh.content(rec["path"], ref)
        if got is None:
            return ""
        return manifest.read(got[0], rec["deployment"], rec["container"])[0]

    def _open(self, gh: Any, rec: dict[str, Any], rkey: str) -> None:
        inc, number = rec["incident_id"], rec["number"]
        pr = gh.pull(number)
        head = str((pr.get("head") or {}).get("sha") or "")
        if pr.get("merged"):
            self._on_merged(gh, rec, rkey, pr, head)
            return
        if pr.get("state") == "closed":
            self._save(rkey, status="closed", closed_at=pr.get("closed_at"))
            self.audit.event(inc, "closed_without_merge", number=number, closed_at=pr.get("closed_at"), github=gh.trace)
            self._state(rec, {"status": "closed"}, notice="config_pr_closed")
            self.audit.release(rec["lock"], inc)
            return

        value = self._value(gh, rec, gh.branch_sha(self.cfg.base_branch))
        if value != rec["from"]:
            why = f"main 의 값이 {rec['from']} 에서 {value or '없음'} 로 바뀌었다"
            gh.comment(number, f"IncidentOps: {why}. 이 PR 은 더 이상 유효하지 않아 닫습니다.")
            gh.close_pull(number)
            self._save(rkey, status="stale", reasons=[why])
            self.audit.event(inc, "stale", number=number, reasons=[why], github=gh.trace)
            self._state(rec, {"status": "stale"}, notice="config_pr_stale", detail=why)
            self.audit.release(rec["lock"], inc)
            return

        notified = set(rec.get("notified") or [])
        conclusion = gh.check_conclusion(head, self.cfg.check_name)
        foreign = self._foreign(gh, rec, head)
        new: list[str] = []
        if foreign and "modified" not in notified:
            self.audit.event(inc, "modified", number=number, commits=foreign, head_sha=head, github=gh.trace)
            self._state(rec, {"modified": True}, notice="config_pr_modified")
            new.append("modified")
        if conclusion not in ("success", "pending", "missing") and "check_failed" not in notified:
            self.audit.event(inc, "check_failed", number=number, conclusion=conclusion, head_sha=head, github=gh.trace)
            self._state(rec, {"check": conclusion}, notice="config_pr_check_failed", detail=conclusion)
            new.append("check_failed")
        if self._age(rec.get("opened_at")) > self.cfg.reminder_seconds and "reminder" not in notified:
            self._state(rec, {}, notice="config_pr_reminder")
            new.append("reminder")
        if new or conclusion != rec.get("check"):
            self._save(rkey, check=conclusion, last_head_sha=head, notified=sorted(notified | set(new)))

    def _on_merged(self, gh: Any, rec: dict[str, Any], rkey: str, pr: dict[str, Any], head: str) -> None:
        inc, number = rec["incident_id"], rec["number"]
        merge_sha = str(pr.get("merge_commit_sha") or "")
        merged_at = str(pr.get("merged_at") or timeutil.iso(self.d.now()))
        conclusion = gh.check_conclusion(head, self.cfg.check_name)
        value = self._value(gh, rec, merge_sha)
        merged = {"status": "merged", "merged_by": str((pr.get("merged_by") or {}).get("login") or ""), "merged_at": merged_at,
                  "merge_sha": merge_sha, "merged_head_sha": head, "check": conclusion,
                  "merged_with_failed_check": conclusion != "success", "modified": bool(self._foreign(gh, rec, head)),
                  "merged_value": value, "value_mismatch": value != rec["to"]}
        action = {"action_id": rec["action_id"], "kind": "pr_merge", "status": "executed", "executed_at": merged_at,
                  "occurrence": rec.get("occurrence", 0), "merge_sha": merge_sha, "argo_app": rec["argo_app"]}
        self.audit.event(inc, "merged", number=number, **{k: v for k, v in merged.items() if k != "status"}, github=gh.trace)
        flags = [t for k, t in (("merged_with_failed_check", "pr-check 가 통과하지 않은 상태로 병합됐다"),
                                ("modified", "PR 에 사람이 추가한 커밋이 있다"),
                                ("value_mismatch", f"병합된 값이 제안한 값과 다르다({value or '없음'})")) if merged[k]]
        ok = self._state(rec, merged, notice="config_pr_merged", detail="; ".join(flags),
                         extra=lambda s: s.__setitem__("last_action", action))
        self._save(rkey, **merged)
        if not ok:
            got = self.d.store.get(rec["state_key"])
            if got is None or decode(got[0]).get("incident_id") != inc:
                self.audit.event(inc, "incident_replaced", note="병합 시점에 사건 상태가 새 사건으로 바뀌어 복구 확인을 하지 않는다")
                self.audit.release(rec["lock"], inc)
            else:
                raise Unavailable("병합 결과를 상태에 쓰지 못했다")  # 다음 주기에 다시 시도한다
        emit("PR 병합 확인", incident=inc, number=number)

    def _merged(self, rec: dict[str, Any], rkey: str) -> None:
        inc = rec["incident_id"]
        got = self.d.store.get(rec["state_key"])
        st = decode(got[0]) if got else {}
        result = None
        if st.get("incident_id") == inc:
            rc = obj(st, "recovery_check")
            if rc.get("action_id") == rec["action_id"] and rc.get("status") in RECOVERY_FINAL:
                result = rc
        else:  # 새 사건으로 바뀌었으면 Collector 가 사건 폴더에 남긴 기록을 읽는다
            saved = self.d.store.get(str(rec["prefix"]) + f"recovery/{rec['action_id']}.json")
            result = decode_record(saved[0]) if saved else None
        if result is not None:
            summary = {k: result.get(k) for k in ("status", "applied_at", "checked_at", "detail", "observed")}
            self.audit.event(inc, "recovery", before={"memory_limit": rec["from"], "verification": rec["verification"]}, after=summary)
            self._save(rkey, status="done", recovery=summary)
        elif self._age(rec.get("merged_at")) > self.cfg.recovery_wait_seconds:
            self.audit.event(inc, "recovery_unknown", note="병합 뒤 정해진 시간 안에 복구 판정이 없었다")
            self._save(rkey, status="done", recovery={"status": "unknown"})
        else:
            return
        self.audit.release(rec["lock"], inc)


def decode_record(data: bytes) -> dict[str, Any]:
    import json
    v = json.loads(data.decode("utf-8"))
    return v if isinstance(v, dict) else {}
