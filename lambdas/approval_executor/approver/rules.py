"""안전 규칙 판정(순수 함수). 네트워크 호출 없이 읽어 온 값만 보고 거부 사유 목록을 돌려준다(빈 목록 = 통과).

규칙 번호는 docs/SAFETY_RULES.md 를 따른다. 하나라도 사유가 있으면 실행하지 않는다.
"""

from __future__ import annotations

import re
from typing import Any

from . import actions, config, timeutil
from .slack import ts_key
from .state import obj

TRUSTED_MATCH_METHODS = ("webhook_id", "reference_id")
_EXACT_PHRASE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9-]{0,62}) 승인$")


# ---- R1: 조사·사건 매칭 ----

def r1(st: dict[str, Any]) -> list[str]:
    out: list[str] = []
    task = st.get("task_id")
    # 2026-12-23 R2: L4 의 reference_id(GetBacklogTask reference 9개 조건, docs/L4_REFERENCE_MATCHING_PLAN.md)도 확정 연결로 인정.
    # 그 밖(body·time·없음)은 계속 거부한다. 아래 조건(조사 ID·완료 이벤트·보고 요청·발생 번호)과 다른 규칙은 그대로다.
    if st.get("match_method") not in TRUSTED_MATCH_METHODS:
        out.append("R1: 조사 연결 방법이 webhook_id·reference_id 가 아니다(자동 복구 금지)")
    if not isinstance(task, str) or not task:
        out.append("R1: 확정된 조사 ID 가 없다")
    ie = obj(st, "investigation_event")
    if ie.get("task_id") != task or ie.get("status") != "completed":
        out.append("R1: 조사 완료 이벤트가 확정된 조사와 맞지 않다")
    rep = obj(st, "report")
    if not rep.get("request_id"):
        out.append("R1: Kiro 보고 요청 기록이 없다")
    elif rep.get("occurrence") != st.get("reopen_count"):
        out.append("R1: 보고서가 현재 발생(reopen_count)의 것이 아니다(재발 전 발생)")
    return out


# ---- R4: Pod ----

def controller_ref(obj_: dict[str, Any] | None) -> dict[str, Any] | None:
    """controller=true 인 ownerReference 가 정확히 하나면 그것(아니면 None)."""
    refs = [r for r in ((obj_ or {}).get("metadata") or {}).get("ownerReferences") or []
            if isinstance(r, dict) and r.get("controller") is True]
    return refs[0] if len(refs) == 1 else None


def owner_problems(pod: dict[str, Any], rs: dict[str, Any] | None, dep: dict[str, Any] | None,
                   key: dict[str, Any]) -> tuple[list[str], dict[str, str]]:
    """R4-3: 실제로 조회한 Pod -> ReplicaSet -> Deployment 의 이름·UID 를 서로 대조한다(이름 규칙으로 추정하지 않는다)."""
    info = {"replicaset": "-", "replicaset_uid": "-", "deployment": "-", "deployment_uid": "-"}
    ref = controller_ref(pod)
    if ref is None or ref.get("kind") != "ReplicaSet" or ref.get("apiVersion") != "apps/v1" \
            or not ref.get("name") or not ref.get("uid"):
        return ["R4-3: Pod 의 소유자(controller)가 ReplicaSet 하나가 아니다(Job·단독 Pod 등)"], info
    rm = (rs or {}).get("metadata") or {}
    if rs is None:
        return [f"R4-3: 소유 ReplicaSet {str(ref['name'])[:80]} 이 없다"], info
    if rm.get("name") != ref["name"] or rm.get("uid") != ref["uid"] or rm.get("namespace") != config.TARGET_NAMESPACE:
        return ["R4-3: ReplicaSet 의 이름·UID 가 Pod 의 소유자 기록과 다르다(교체됐거나 다른 객체)"], info
    info.update(replicaset=str(rm["name"]), replicaset_uid=str(rm["uid"]))
    if rm.get("deletionTimestamp"):
        return ["R4-3: 소유 ReplicaSet 이 삭제 중이다"], info
    dref = controller_ref(rs)
    if dref is None or dref.get("kind") != "Deployment" or dref.get("apiVersion") != "apps/v1" \
            or not dref.get("name") or not dref.get("uid"):
        return ["R4-3: ReplicaSet 이 Deployment 에 의해 관리되지 않는다"], info
    dm = (dep or {}).get("metadata") or {}
    if dep is None:
        return [f"R4-3: 소유 Deployment {str(dref['name'])[:80]} 가 없다"], info
    if dm.get("name") != dref["name"] or dm.get("uid") != dref["uid"] or dm.get("namespace") != config.TARGET_NAMESPACE:
        return ["R4-3: Deployment 의 이름·UID 가 ReplicaSet 의 소유자 기록과 다르다(교체됐거나 다른 객체)"], info
    info.update(deployment=str(dm["name"]), deployment_uid=str(dm["uid"]))
    out: list[str] = []
    if dm.get("deletionTimestamp"):
        out.append("R4-3: 소유 Deployment 가 삭제 중이다")
    if dm["name"] not in actions.deployments(key):
        out.append(f"R4-3: Pod 의 Deployment({str(dm['name'])[:80]})가 사건 workload 와 다르다")
    sel = selector(dep)
    labels = (pod.get("metadata") or {}).get("labels") or {}
    if sel is None:
        out.append("R4-3: Deployment selector 를 확인할 수 없다(matchLabels 만 지원)")
    elif any(labels.get(k) != v for k, v in sel.items()):
        out.append("R4-3: Pod 라벨이 Deployment selector 와 맞지 않다")
    return out, info


def selector(dep: dict[str, Any] | None) -> dict[str, str] | None:
    sel = ((dep or {}).get("spec") or {}).get("selector") or {}
    ml = sel.get("matchLabels")
    if sel.get("matchExpressions") or not isinstance(ml, dict) or not ml:
        return None
    return {str(k): str(v) for k, v in ml.items()}


def ready(pod: dict[str, Any]) -> bool:
    for c in (pod.get("status") or {}).get("conditions") or []:
        if isinstance(c, dict) and c.get("type") == "Ready":
            return c.get("status") == "True"
    return False


def _statuses(pod: dict[str, Any]) -> list[dict[str, Any]]:
    s = pod.get("status") or {}
    return [cs for cs in (s.get("containerStatuses") or []) + (s.get("initContainerStatuses") or []) if isinstance(cs, dict)]


def _reason(part: Any, k: str) -> str:
    r = ((part or {}).get(k) or {}).get("reason") if isinstance(part, dict) else None
    return r if isinstance(r, str) else ""


def current_reasons(pod: dict[str, Any]) -> set[str]:
    """지금 상태(state)의 waiting·terminated 사유."""
    return {r for cs in _statuses(pod) for r in (_reason(cs.get("state"), "waiting"), _reason(cs.get("state"), "terminated")) if r}


def past_reasons(pod: dict[str, Any]) -> set[str]:
    """이전 종료 기록(lastState.terminated)의 사유. 이것만으로는 현재 장애로 보지 않는다."""
    return {r for cs in _statuses(pod) if (r := _reason(cs.get("lastState"), "terminated"))}


def current_fault(pod: dict[str, Any], want: str) -> bool:
    """Pod 가 지금 조치안의 장애 상태인가(R4-5).

    - Ready 인 Pod 는 정상이다(과거 OOMKilled 기록이 있어도 삭제하지 않는다).
    - NotReady: Ready 조건이 True 가 아니면 장애.
    - 그 밖의 사유: 같은 컨테이너의 현재 waiting·terminated 사유가 같거나,
      이전 종료 사유가 같고 그 컨테이너가 지금 CrashLoopBackOff 로 재시작을 기다리는 중일 때만(OOM 반복 중) 장애로 본다.
    """
    if ready(pod):
        return False
    if want == "NotReady":
        return True
    for cs in _statuses(pod):
        w, t = _reason(cs.get("state"), "waiting"), _reason(cs.get("state"), "terminated")
        if want in (w, t):
            return True
        if _reason(cs.get("lastState"), "terminated") == want and w == "CrashLoopBackOff":
            return True
    return False


def restarts(pod: dict[str, Any]) -> int:
    return sum(int(cs.get("restartCount") or 0) for cs in (pod.get("status") or {}).get("containerStatuses") or []
               if isinstance(cs, dict))


def pod_problems(pod: dict[str, Any] | None, rs: dict[str, Any] | None, dep: dict[str, Any] | None, target: dict[str, str],
                 key: dict[str, Any], pods: list[dict[str, Any]]) -> tuple[list[str], list[str], dict[str, Any]]:
    """(거부 사유, 경고, 화면 표시용 정보)."""
    if pod is None:
        return ["R4-2: Pod 가 없다(이미 교체됐거나 삭제됨)"], [], {}
    meta = pod.get("metadata") or {}
    out: list[str] = []
    if meta.get("namespace") != config.TARGET_NAMESPACE:
        out.append("R4-1: 허용 네임스페이스의 Pod 가 아니다")
    if meta.get("name") != target["pod"] or meta.get("uid") != target["uid"]:
        out.append("R4-2: Pod 이름·UID 가 조치안과 다르다(이미 교체됨)")
    if meta.get("deletionTimestamp"):
        out.append("R4-2: Pod 가 이미 삭제 중이다")
    own, oinfo = owner_problems(pod, rs, dep, key)
    out += own
    if not current_fault(pod, target["reason"]):
        out.append("R4-5: Pod 가 지금 조치안의 장애 상태가 아니다(Ready 이거나 과거 종료 기록만 있다)")
    sel = selector(dep) if not own else None
    others = 0
    for p in pods:
        m = p.get("metadata") or {}
        lb = m.get("labels") or {}
        if sel and m.get("uid") != target["uid"] and not m.get("deletionTimestamp") and ready(p) \
                and all(lb.get(k) == v for k, v in sel.items()):
            others += 1
    warnings = []
    if sel and others == 0:
        warnings.append(f"R4-6: 같은 Deployment({oinfo['deployment']})에 Ready 인 다른 Pod 가 없다. 삭제하면 새 Pod 가 준비될 때까지 처리할 Pod 가 없다")
    warnings.append("알림은 workload 단위다. 이 Pod 를 고른 근거는 Pod 자신의 현재 상태(위 상태·Ready)다")
    info = {**oinfo, "ready": ready(pod), "reasons": sorted(current_reasons(pod)), "past": sorted(past_reasons(pod)),
            "restarts": restarts(pod), "ready_others": others}
    return out, warnings, info


# ---- R4-4 / R2-3: 알림 firing ----

def _same_time(a: Any, b: Any) -> bool:
    ta, tb = timeutil.parse(a if isinstance(a, str) else None), timeutil.parse(b if isinstance(b, str) else None)
    return ta is not None and tb is not None and abs((ta - tb).total_seconds()) < 1.0


def alert_firing(alerts: list[dict[str, Any]], st: dict[str, Any]) -> tuple[bool | None, str]:
    """(True=현재 발생이 firing, False=해소, None=판단 불가). None 이면 실행하지 않는다.

    Alertmanager 알림의 fingerprint·startsAt 을 사건 상태(fingerprints)의 현재 발생 기록과 대조한다.
    Collector 는 재발(새 startsAt)을 받으면 그 fingerprint 의 starts_at 을 새 값으로 바꾼다. 따라서 startsAt 이 기록과 다르면
    이전 발생의 알림이거나 Collector 가 아직 반영하지 않은 새 발생이다. 어느 쪽인지 확정할 수 없으므로 실행하지 않는다.
    """
    key = obj(st, "key")
    want = {"incidentops": "true", "fault_class": key.get("fault_class"), "namespace": key.get("namespace"),
            "workload": key.get("workload")}
    matched = []
    for a in alerts:
        lb = a.get("labels") or {}
        if any(lb.get(k) != v for k, v in want.items()):
            continue
        if any(lb.get(k) not in (None, key.get(k)) for k in ("environment", "cluster")):
            continue
        if lb.get("alertname") != st.get("alertname"):
            continue
        matched.append(a)
    if not matched:
        return False, "Alertmanager 에 이 사건의 알림이 없다(이미 해소됨)"
    active = [a for a in matched if str((a.get("status") or {}).get("state", "")) in ("active", "suppressed")]
    if not active:
        return None, "알림 상태를 확인할 수 없다(처리 전 unprocessed)"
    fps = obj(st, "fingerprints")
    for a in active:
        rec = fps.get(str(a.get("fingerprint") or ""))
        if isinstance(rec, dict) and rec.get("status") == "firing" and _same_time(a.get("startsAt"), rec.get("starts_at")):
            return True, ""
    return None, "알림의 발생 시각(startsAt)이 사건의 현재 발생 기록과 다르다(이전 발생과 새 발생을 구분할 수 없다)"


# ---- R3: PR ----

def _path_app(name: str) -> str | None:
    if not isinstance(name, str) or ".." in name or name.startswith("/") or "\\" in name:
        return None
    parts = name.split("/")
    if any(p in ("prod", "base") for p in parts):
        return None
    for prefix, app in config.ALLOWED_PATHS.items():
        if name.startswith(prefix) and len(name) > len(prefix):
            return app
    return None


def pr_problems(cfg: Any, key: dict[str, Any], target: dict[str, str], pr: dict[str, Any], files: list[dict[str, Any]],
                tree: dict[str, Any], runs: list[dict[str, Any]]) -> tuple[list[str], dict[str, Any]]:
    out: list[str] = []
    base, head, user = pr.get("base") or {}, pr.get("head") or {}, pr.get("user") or {}
    if pr.get("state") != "open" or pr.get("merged") or pr.get("draft"):
        out.append("R3-1: PR 이 열린 상태가 아니다(닫힘·병합됨·초안)")
    if base.get("ref") != config.BASE_BRANCH or (base.get("repo") or {}).get("full_name") != cfg.github_repo:
        out.append("R3-1: PR 의 base 가 Config 저장소 main 이 아니다")
    if (head.get("repo") or {}).get("full_name") != cfg.github_repo:
        out.append("R3-1: 다른 저장소(fork)에서 온 PR 이다")
    if head.get("sha") != target["head_sha"]:
        out.append("R3-2: head SHA 가 조치안과 다르다(승인 뒤 새 커밋)")
    if user.get("login") != cfg.kiro_github_login or user.get("type") != "Bot":
        out.append("R3-5: PR 작성자가 Kiro GitHub App 이 아니다")
    if pr.get("mergeable") is None:
        out.append("R3-7: GitHub 가 병합 가능 여부를 계산 중이다(잠시 후 다시)")
    elif pr.get("mergeable") is not True:
        out.append("R3-7: 병합할 수 없는 PR 이다(충돌)")
    if pr.get("mergeable_state") not in ("clean", "blocked"):
        out.append(f"R3-7: 병합 상태가 {str(pr.get('mergeable_state'))[:20]} 이다(base 최신 반영 필요 등)")

    if not files:
        out.append("R3-4: 변경 파일이 없다")
    if len(files) > cfg.max_pr_files:
        out.append(f"R3-4: 변경 파일이 {len(files)}개로 많다(최대 {cfg.max_pr_files})")
    apps: set[str | None] = set()
    for f in files:
        name = f.get("filename")
        if f.get("status") not in ("added", "modified"):
            out.append(f"R3-4: 삭제·이름 변경·복사·모드 변경 파일이 있다({str(name)[:80]})")
        app = _path_app(str(name))
        if app is None:
            out.append(f"R3-4: 허용 경로 밖 파일이 있다({str(name)[:80]})")
        apps.add(app)
        if not isinstance(f.get("patch"), str):
            out.append(f"R3-3: diff 를 확인할 수 없는 파일이 있다(바이너리·대용량: {str(name)[:80]})")
    if files and actions.diff_hash(files) != target["diff_hash"]:
        out.append("R3-3: 변경 내용(diff 해시)이 조치안과 다르다")
    if apps and apps != {target["argo_app"]}:
        out.append("R3-4: 변경 파일의 Argo 앱이 조치안의 Argo 앱과 다르다")
    reason = actions.allowed(key, "pr_merge", target["argo_app"])
    if reason:
        out.append("R3-4: " + reason)

    if tree.get("truncated") is not False:
        out.append("R3-4: 파일 모드를 확인할 수 없다(tree 응답이 잘림)")
    modes = {str(e.get("path")): (e.get("mode"), e.get("type")) for e in tree.get("tree") or [] if isinstance(e, dict)}
    for f in files:
        mode = modes.get(str(f.get("filename")))
        if mode != ("100644", "blob"):
            out.append(f"R3-4: 일반 파일(100644)이 아니다(심볼릭 링크·실행 권한: {str(f.get('filename'))[:80]})")

    mine = [r for r in runs if (r.get("app") or {}).get("slug") == config.CHECK_RENDER_APP
            and r.get("head_sha") == target["head_sha"] and r.get("name") == config.CHECK_RENDER]
    if not mine:
        out.append("R3-6: head SHA 의 check-render 결과가 없다")
    elif any(r.get("status") != "completed" or r.get("conclusion") != "success" for r in mine):
        out.append("R3-6: check-render 가 성공 상태가 아니다(최신 실행 기준)")

    info = {
        "title": str(pr.get("title") or ""), "author": str(user.get("login") or ""), "base": str(base.get("ref") or ""),
        "files": [str(f.get("filename")) for f in files], "additions": sum(int(f.get("additions") or 0) for f in files),
        "deletions": sum(int(f.get("deletions") or 0) for f in files),
    }
    return out, info


def base_problems(main_sha: str, cmp: dict[str, Any]) -> list[str]:
    """R3-9: head 가 main 최신 커밋을 포함하는가(base 가 바뀐 뒤 갱신하지 않은 PR 은 병합하지 않는다)."""
    out: list[str] = []
    if not isinstance(main_sha, str) or len(main_sha) != 40:
        out.append("R3-9: main 최신 커밋을 확인할 수 없다")
    if cmp.get("behind_by") != 0 or cmp.get("status") != "ahead" or (cmp.get("merge_base_commit") or {}).get("sha") != main_sha:
        out.append("R3-9: PR 이 main 최신 커밋을 포함하지 않는다(base 가 바뀌었다. PR 갱신 뒤 다시 등록)")
    return out


# ---- R2: 승인 메시지 ----

def newer_plans(msgs: list[dict[str, Any]], after_ts: str, kiro_bot_id: str) -> list[str]:
    """등록된 조치안 뒤에 Kiro 가 올린 다른 조치안 메시지(ts). 하나라도 있으면 이전 승인은 무효다."""
    return [str(m.get("ts")) for m in msgs if m.get("bot_id") == kiro_bot_id and actions.MARK in str(m.get("text") or "")
            and ts_key(str(m.get("ts", ""))) > ts_key(after_ts)]


def approvals(msgs: list[dict[str, Any]], after_ts: str, workload: str, approvers: frozenset[str]) -> tuple[list[dict[str, Any]], str]:
    """after_ts 뒤의 유효한 승인 메시지(오래된 순)와, 없을 때의 대표 거부 사유."""
    notes: set[str] = set()
    out: list[dict[str, Any]] = []
    for m in msgs:
        text = str(m.get("text") or "").strip()
        hit = _EXACT_PHRASE.match(text)
        if not hit:
            continue
        if ts_key(str(m.get("ts", ""))) <= ts_key(after_ts):
            notes.add("early")
            continue
        if m.get("subtype"):
            continue  # 삭제 표시·시스템 메시지
        if m.get("bot_id"):
            notes.add("bot")
            continue
        if hit.group(1) != workload:
            notes.add("workload")
            continue
        if m.get("user") not in approvers:
            notes.add("approver")
            continue
        if m.get("edited"):
            notes.add("edited")
            continue
        out.append(m)
    for k, why in (("edited", "R2-1: 승인 메시지가 수정됐다(수정된 승인은 인정하지 않는다)"),
                   ("approver", "R2-1: 승인자 목록 밖 사용자의 승인이다"),
                   ("bot", "R2-1: 봇이 쓴 승인은 인정하지 않는다"),
                   ("workload", "R2-1: 승인 문구의 workload 가 이 사건과 다르다"),
                   ("early", "R2-1: 승인이 등록된 조치안·확인 메시지보다 앞선다")):
        if not out and k in notes:
            return out, why
    return out, "" if out else "R2-1: 승인 메시지가 없다"
