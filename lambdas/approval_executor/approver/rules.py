"""안전 규칙 판정(순수 함수). 네트워크 호출 없이 읽어 온 값만 보고 거부 사유 목록을 돌려준다(빈 목록 = 통과).

규칙 번호는 docs/SAFETY_RULES.md 를 따른다. 하나라도 사유가 있으면 실행하지 않는다.
"""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from . import actions, config, timeutil
from .slack import ts_key
from .state import obj

TRUSTED_MATCH_METHODS = ("webhook_id", "reference_id")
_EXACT_PHRASE = re.compile(r"^승인 (INC-[0-9]{3,12}) (AP-[0-9a-f]{8})$")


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
        out.append("R1: 승인 요청 기록이 없다")
    elif rep.get("occurrence") != st.get("reopen_count"):
        out.append("R1: 승인 요청이 현재 발생(reopen_count)의 것이 아니다(재발 전 발생)")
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
    if dm["name"] != str(key.get("workload", "")):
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
    """Pod 가 지금 조치안의 장애 상태이고 kubelet 의 자체 복구로 풀리지 않는 상태인가(R4-5).

    - Ready 인 Pod 는 정상이다(과거 OOMKilled 기록이 있어도 삭제하지 않는다).
    - NotReady: Running 이고 모든 컨테이너가 running 일 때만. 대기·종료 중이면 다른 장애이거나 kubelet 이 처리하는 중이다.
    - OOMKilled: 지금 CrashLoopBackOff 대기이고 이전 종료 사유가 OOMKilled(재시작이 반복되는 중). 막 종료된 것은 kubelet 이 곧 다시 시작한다.
    - CrashLoopBackOff: 지금 그 대기 상태.
    """
    if ready(pod):
        return False
    if want == "NotReady":
        cs = (pod.get("status") or {}).get("containerStatuses") or []
        return (pod.get("status") or {}).get("phase") == "Running" and bool(cs) and \
            all(isinstance(c, dict) and "running" in (c.get("state") or {}) for c in cs)
    for cs in _statuses(pod):
        if _reason(cs.get("state"), "waiting") != "CrashLoopBackOff":
            continue
        if want == "CrashLoopBackOff" or _reason(cs.get("lastState"), "terminated") == want:
            return True
    return False


def unready_since(pod: dict[str, Any]) -> Any:
    for c in (pod.get("status") or {}).get("conditions") or []:
        if isinstance(c, dict) and c.get("type") == "Ready" and c.get("status") == "False":
            return timeutil.parse(c.get("lastTransitionTime"))
    return None


def self_recovery(pod: dict[str, Any], dep: dict[str, Any] | None, want: str, now: Any) -> list[str]:
    """Kubernetes 가 스스로 고치는 중이면 끼어들지 않는다. 확인할 값이 없으면 거부한다."""
    out: list[str] = []
    meta, spec, status = ((dep or {}).get(k) or {} for k in ("metadata", "spec", "status"))
    gen, seen = meta.get("generation"), status.get("observedGeneration")
    if not isinstance(gen, int) or not isinstance(seen, int) or seen < gen \
            or int(status.get("updatedReplicas") or 0) < int(spec.get("replicas", 1)):
        out.append("R4-7: Deployment 가 업데이트 중이거나 상태를 확인할 수 없다(자체 복구를 먼저 둔다)")
    if want != "NotReady":
        return out
    limit = now - timedelta(seconds=config.MIN_UNREADY_SECONDS)
    since = unready_since(pod)
    if since is None or since > limit:
        out.append(f"R4-7: NotReady 가 {config.MIN_UNREADY_SECONDS // 60}분 넘게 이어지지 않았다(kubelet·readiness 가 처리 중일 수 있다)")
    for cs in (pod.get("status") or {}).get("containerStatuses") or []:
        started = timeutil.parse((((cs or {}).get("state") or {}).get("running") or {}).get("startedAt"))
        if started is None or started > limit:
            out.append("R4-7: 컨테이너가 최근에 다시 시작됐다(자체 복구 중)")
            break
    return out


def restarts(pod: dict[str, Any]) -> int:
    return sum(int(cs.get("restartCount") or 0) for cs in (pod.get("status") or {}).get("containerStatuses") or []
               if isinstance(cs, dict))


def pod_problems(pod: dict[str, Any] | None, rs: dict[str, Any] | None, dep: dict[str, Any] | None, target: dict[str, str],
                 key: dict[str, Any], pods: list[dict[str, Any]], now: Any) -> tuple[list[str], list[str], dict[str, Any]]:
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
        out.append("R4-5: Pod 가 지금 조치안의 장애 상태가 아니다(Ready 이거나, 다른 상태이거나, 과거 종료 기록만 있다)")
    out += self_recovery(pod, dep, target["reason"], now)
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


# ---- R2: 승인 메시지 ----

def approvals(msgs: list[dict[str, Any]], after_ts: str, inc: str, approval_id: str,
              approvers: frozenset[str]) -> tuple[list[dict[str, Any]], str]:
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
        if (hit.group(1), hit.group(2)) != (inc, approval_id):
            notes.add("id")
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
                   ("id", "R2-1: 사건 번호·승인 ID 가 현재 승인 요청과 다르다"),
                   ("early", "R2-1: 승인이 승인 요청 메시지보다 앞선다")):
        if not out and k in notes:
            return out, why
    return out, "" if out else "R2-1: 승인 메시지가 없다"
