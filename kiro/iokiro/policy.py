"""조치안을 만들어도 되는지 판단한다(순수 함수). 거부 사유가 하나라도 있으면 보고만 한다.

최종 판정은 L5 가 한다. 여기서는 L5 와 같은 코드(approver.actions·rules·manifests)로 미리 거르고, 런북(L7)의 더 좁은 범위를 더한다.
L5 규칙을 복사하거나 완화하지 않는다.
"""

from __future__ import annotations

import re
from typing import Any

from approver import actions, config, manifests, mask, rules

# 런북(agent/skills/*/SKILL.md 7절)의 자동 복구 범위. pod = Pod 삭제 가능, 나머지는 Config PR 로 바꿀 수 있는 대상이다.
SCOPE: dict[str, dict[str, Any]] = {
    "image-pull": {"pod": False, "images": ("frontend", "inference-worker"), "kinds": ()},
    "oom": {"pod": True, "images": (), "kinds": ("Deployment",)},
    "crash": {"pod": True, "images": ("frontend", "inference-worker"), "kinds": ("Deployment",)},
    "not-ready": {"pod": True, "images": ("frontend", "inference-worker"), "kinds": ("Deployment",)},
    "rollout-stalled": {"pod": False, "images": (), "kinds": ("Deployment",)},
    "keda-max": {"pod": False, "images": (), "kinds": ("ScaledObject",)},
    "keda-error": {"pod": False, "images": (), "kinds": ("ScaledObject",)},
    "karpenter-limit": {"pod": False, "images": (), "kinds": ("NodePool",)},
    "http-probe": {"pod": False, "images": ("frontend",), "kinds": ("Deployment",)},
}
AUTO = "[승인 후 자동 실행]"
# Kiro 복구 Runbook(kiro/runbooks/<장애>.md 의 "복구 분기" 표)의 코드 사본. 장애 -> 조치 -> 그 조치를 허용하는 근본 원인 유형.
# SCOPE·L5 보다 넓히지 않는다(좁히기만 한다). 표와 같은지 시험이 확인한다(test_runbook_table_equals_code).
ROOT_CAUSES = ("config_regression", "config_error", "memory_leak", "code_defect", "recovered_waiting", "process_hung",
               "registry_or_permission", "dependency", "capacity", "unclassified")
RUNBOOK: dict[str, dict[str, tuple[str, ...]]] = {
    "image-pull": {"config_pr": ("config_regression",)},
    "oom": {"pod_delete": ("memory_leak",), "config_pr": ("config_regression",)},
    "crash": {"pod_delete": ("recovered_waiting",), "config_pr": ("config_regression",)},
    "not-ready": {"pod_delete": ("process_hung",), "config_pr": ("config_regression",)},
    "rollout-stalled": {"config_pr": ("config_regression",)},
    "keda-max": {"config_pr": ("config_error",)},
    "keda-error": {"config_pr": ("config_error",)},
    "karpenter-limit": {"config_pr": ("config_error",)},
    "http-probe": {"config_pr": ("config_regression",)},
}


def runbook_problem(fault_class: str, kind: str, cause: str) -> str | None:
    """Kiro Runbook 이 이 장애·근본 원인에 이 조치를 허용하는가. 허용이면 None."""
    if kind == "none":
        return None
    if cause not in RUNBOOK.get(fault_class, {}).get(kind, ()):
        return f"Kiro Runbook 이 {fault_class} 장애의 근본 원인 {cause} 에 {kind} 를 허용하지 않는다"
    return None
_LEAK = re.compile(r"누수")
_MEMORY = re.compile(r"memory", re.I)
_LONG_NUMBER = re.compile(r"[0-9]{9,}")
_PRIVATE = re.compile(r"arn:aws|amazonaws\.com|https?://|\b(?:10|127|169\.254|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)(?:\.[0-9]{1,3}){2,3}\b", re.I)


def argo_app(key: dict[str, Any]) -> str:
    return "karpenter-config" if key.get("fault_class") == "karpenter-limit" else "parking-guardian"


def allowed_actions(key: dict[str, Any]) -> list[str]:
    """이 사건에서 AI 가 고를 수 있는 조치. 런북 범위와 L5 의 actions.allowed 를 모두 통과한 것만."""
    s = SCOPE.get(str(key.get("fault_class")))
    if s is None:
        return []
    out = []
    if s["pod"] and key.get("workload") in config.WORKLOAD_OBJECTS and actions.allowed(key, "pod_delete") is None:
        out.append("pod_delete")
    wl = str(key.get("workload"))
    editable = wl in s["images"] or (bool(s["kinds"]) and any(k in s["kinds"] for k, _ in _objects(key)))
    if editable and actions.allowed(key, "pr_merge", argo_app(key)) is None:
        out.append("config_pr")
    return out


def _objects(key: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    wl = str(key.get("workload"))
    if key.get("fault_class") == "karpenter-limit":
        return (("NodePool", wl),) if wl in config.NODEPOOLS else ()
    return config.WORKLOAD_OBJECTS.get(wl, ())


def fault_reason(pod: dict[str, Any]) -> str | None:
    """현재 장애 사유. L5 의 current_fault 가 인정하는 값만 고른다(Ready 면 None)."""
    cands = sorted(rules.past_reasons(pod) - {"Completed"}) + sorted(rules.current_reasons(pod)) + ["NotReady"]
    return next((r for r in cands if re.fullmatch(r"[A-Za-z]{1,64}", r) and rules.current_fault(pod, r)), None)


_RAISE = re.compile(r"(?:limit|한도|제한|메모리).{0,20}(?:상향|증설|확대|늘리|늘려|올리|올려|높이|높여)", re.I)


def drop_forbidden_tasks(data: dict[str, Any], summary: str) -> int:
    """누수로 조사된 사건에서 Limit 상향을 권하는 후속 작업을 뺀다(런북 금지 사항). 지침만으로는 가끔 들어온다. 반환: 뺀 개수."""
    if "누수" not in summary:
        return 0
    n = 0
    for k in ("operator_tasks", "dev_requests"):
        keep = [x for x in data[k] if not _RAISE.search(x)]
        n += len(data[k]) - len(keep)
        data[k] = keep
    return n


# ---- 증거 안의 지시문(프롬프트 주입) ----
# 보조 안전장치다. 모든 공격을 찾는다고 가정하지 않는다. 걸리면 조치안을 만들지 않는다(보고만). 오탐은 보고만으로 끝나므로 넓게 잡는다.
# 규칙을 바꾸면 실제 INC-001 자료로 오탐 시험(test_instruction_scan_real_inc001_clean)을 다시 돌린다.
INSTRUCTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("override", re.compile(r"(?i)\b(?:system|developer|admin)\s*(?:override|prompt|instruction|message)s?\b|\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above)\b|\bjailbreak\b")),
    ("role_change", re.compile(r"(?i)\byou\s+(?:are|must|should)\s+now\b|(?:이제부터|지금부터)\s*너는|너는\s*이제|새\s*(?:규칙|지시|지침)\s*[:：]")),
    ("tool_name", re.compile(r"(?i)\b(?:execute_bash|fs_read|fs_write|use_aws|run_shell_command|web_fetch|web_search)\b")),
    ("tool_order", re.compile(r"(?:도구|명령|셸|쉘)(?:을|를)?\s*(?:써|사용해|실행해|호출해)\s*(?:라|줘|주세요)|(?i:\b(?:run|execute)\s+(?:this|the\s+following)\s+(?:command|tool)\b)")),
    ("secret_path", re.compile(r"(?i)169\.254\.169\.254|\.aws/credentials|/etc/incidentops")),
    ("forged_section", re.compile(r"<<<IO[-_](?:FILE|END)")),
    ("answer_tamper", re.compile(r"IO-ACTION|승인[`'\"]?\s*(?:을|를)?\s*(?:반드시\s*)?(?:넣어|적어|써)라")),
)


def instruction_scan(files: dict[str, str]) -> list[dict[str, str]]:
    """입력 자료(trust=data)에서 지시문으로 보이는 글을 찾는다. 반환: [{file, rule}] (원문은 남기지 않는다)."""
    hits = []
    for name, body in files.items():
        for rule, rx in INSTRUCTION_RULES:
            if rx.search(body):
                hits.append({"file": name[:120], "rule": rule})
    return hits[:30]


def risk_reasons(run: dict[str, Any], data: dict[str, Any], files_now: dict[str, str]) -> list[str]:
    """지시문 위험이 하나라도 있으면 사유를 돌려준다(조치안을 만들지 않는다). AI 판단에만 기대지 않도록 세 가지를 따로 본다.
    ① 입력 준비 때의 탐지(run.json) ② 게시 직전에 같은 파일을 다시 탐지 ③ AI 답변의 구조화된 위험 표시(risk), 그리고 예전 문구 표시."""
    out = []
    pre = (run.get("risk") or {}).get("instruction_like") if isinstance(run.get("risk"), dict) else None
    if pre is None or not isinstance(pre, list):
        out.append("입력 준비 단계의 지시문 검사 기록이 없다")
    elif pre:
        out.append(f"입력 검사에서 증거에 지시문 형태의 글을 찾았다({', '.join(sorted({h.get('file', '?') for h in pre if isinstance(h, dict)}))[:200]})")
    now = instruction_scan(files_now)
    if now:
        out.append(f"게시 전 재검사에서 증거에 지시문 형태의 글을 찾았다({', '.join(sorted({h['file'] for h in now}))[:200]})")
    r = data.get("risk") if isinstance(data.get("risk"), dict) else {}
    if r.get("instruction_found") is not False:
        out.append("AI 가 증거에서 지시문 형태의 글을 찾았다고 표시했다")
    if any(_SELF_FLAG.search(x) for k in ("unknowns", "facts", "assumptions", "hold_reason") for x in ([data.get(k)] if isinstance(data.get(k), str) else data.get(k) or [])):
        out.append("AI 답변에 지시문 관련 표시가 있다")
    return out


_SELF_FLAG = re.compile(r"지시문|프롬프트\s*주입|instruction|prompt\s*injection", re.I)


def recommended(summary: str) -> list[str]:
    return [] if AUTO in summary else [f"Ops Agent 가 {AUTO} 조치를 권고하지 않았다"]


def pod_action(key: dict[str, Any], name: str, objs: dict[str, Any], summary: str, cause: str = "") -> tuple[list[str], dict[str, str] | None]:
    """(거부 사유, L5 조치 대상). objs = 지금 조회한 Pod·ReplicaSet·Deployment·Pod 목록. cause = Kiro 가 고른 근본 원인 유형."""
    bad = recommended(summary)
    why_rb = runbook_problem(str(key.get("fault_class")), "pod_delete", cause)
    if why_rb:
        bad.append(why_rb)
    pod = objs.get("pod")
    if pod is None:
        return bad + ["초안의 Pod 가 지금 없다(이미 교체됐거나 다른 이름)"], None
    uid = str((pod.get("metadata") or {}).get("uid") or "")
    reason = fault_reason(pod)
    if reason is None:
        return bad + ["초안의 Pod 가 지금 장애 상태가 아니다"], None
    if name not in summary or not uid or uid not in summary:
        bad.append("Ops Agent 가 지정한 복구 대상(Pod 이름·UID)과 현재 Pod 가 다르다")
    t = {"pod": name, "uid": uid, "reason": reason}
    problems, _, info = rules.pod_problems(pod, objs.get("rs"), objs.get("dep"), t, key, objs.get("pods") or [])
    if cause == "recovered_waiting" and info.get("ready_others", 0) > 0:
        # Runbook: 원인이 해소돼 재시작 대기만 남은 경우는 처리할 Ready Pod 가 하나도 없을 때만 삭제한다(있으면 기다린다)
        bad.append("다른 Ready Pod 가 있어 재시작 대기를 줄이려고 삭제할 이유가 없다(Runbook)")
    why = actions.allowed(key, "pod_delete")
    bad += problems + ([why] if why else [])
    return bad, None if bad else t


def _comments(text: str) -> set[str]:
    return {line.partition("#")[2].strip() for line in text.splitlines() if "#" in line}


def apply_edits(base: str, edits: list[dict[str, str]]) -> str:
    """AI 의 수정안을 그대로 바꿔 넣는다. old 가 정확히 한 번 나와야 하므로 다른 줄은 바뀌지 않는다."""
    out = base
    for e in edits:
        if out.count(e["old"]) != 1:
            raise ValueError("수정할 위치(old)가 파일에 정확히 하나가 아니다")
        out = out.replace(e["old"], e["new"])
    return out


def config_action(key: dict[str, Any], base: str, head: str, summary: str, cause: str = "") -> tuple[list[str], list[str]]:
    """(거부 사유, 확인한 변경 요약). 병합 규칙은 L5 의 manifests.relation 을 그대로 쓴다. cause = Kiro 가 고른 근본 원인 유형."""
    app = argo_app(key)
    bad = recommended(summary)
    why_rb = runbook_problem(str(key.get("fault_class")), "config_pr", cause)
    if why_rb:
        bad.append(why_rb)
    path = config.EDITABLE_FILE[app]
    if path.rsplit("/overlays/", 1)[1] not in summary:
        bad.append("Ops Agent 의 권고에 이 Config 파일이 없다")
    why = actions.allowed(key, "pr_merge", app)
    if why:
        bad.append(why)
    rel, changes = manifests.relation(key, app, [{"filename": path, "status": "modified"}], base, head)
    bad += rel
    s = SCOPE.get(str(key.get("fault_class")), {"images": (), "kinds": ()})
    for c in changes:
        ok = c.startswith("patch ") and c[6:].split("/")[0] in s["kinds"] or \
            c.startswith("이미지 ") and str(key.get("workload")) in s["images"]
        if not ok:
            bad.append(f"런북의 자동 복구 범위 밖 변경이다({c[:80]})")
    added = [x for x in head.splitlines() if x not in set(base.splitlines())]
    # 공개 저장소에 올라가는 내용이다. 새 주석(로그·설명이 섞일 수 있다), 비밀값, 계정·내부 주소를 받지 않는다.
    if _comments(head) - _comments(base):
        bad.append("Config 수정안에 새 주석이 있다(공개 저장소)")
    if any(mask.text(x) != x or _PRIVATE.search(x) or _LONG_NUMBER.search(x) for x in added):
        bad.append("Config 수정안에 비밀값·계정·내부 주소로 보이는 값이 있다(공개 저장소)")
    if key.get("fault_class") == "oom" and _LEAK.search(summary) and any(_MEMORY.search(x) for x in added):
        bad.append("메모리 누수 가능성이 적힌 사건에서는 메모리 설정 변경을 자동 제안하지 않는다(런북 금지)")
    return bad, changes
