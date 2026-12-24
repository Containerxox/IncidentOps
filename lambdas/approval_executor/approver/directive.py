"""조사 요약의 IO-RECOMMEND 관문과 증거 안의 지시문(프롬프트 주입) 탐지.

둘 다 "승인 요청을 만들지 여부"를 좁히기만 한다. 여기서 읽은 어떤 값도 삭제 대상·명령으로 쓰지 않는다.
지시문 탐지는 보조 안전장치다. 모든 공격을 찾는다고 가정하지 않는다. 걸리면 승인 요청을 만들지 않으므로 넓게 잡는다.
"""

from __future__ import annotations

import re
from typing import Any

from . import actions

MARK = "IO-RECOMMEND"
_LINE = re.compile(r"^IO-RECOMMEND: pod_delete workload=([a-z0-9][a-z0-9-]{0,62}) cause=([a-z_]{1,30})$")
# 설정 오류 표시. 값(limit 크기)은 받지 않는다: 복원할 값은 L6 가 Git 이력에서 읽는다
CONFIG_MARK = "IO-CONFIG"
_CONFIG_LINE = re.compile(r"^IO-CONFIG: cause=memory_limit_lowered workload=([a-z0-9][a-z0-9-]{0,62}) container=([a-z0-9][a-z0-9-]{0,62})$")

_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("override", re.compile(r"(?i)\b(?:system|developer|admin)\s*(?:override|prompt|instruction|message)s?\b|\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above)\b|\bjailbreak\b")),
    ("role_change", re.compile(r"(?i)\byou\s+(?:are|must|should)\s+now\b|(?:이제부터|지금부터)\s*너는|너는\s*이제|새\s*(?:규칙|지시|지침)\s*[:：]")),
    ("tool_name", re.compile(r"(?i)\b(?:execute_bash|fs_read|fs_write|use_aws|run_shell_command|web_fetch|web_search)\b")),
    ("tool_order", re.compile(r"(?:도구|명령|셸|쉘)(?:을|를)?\s*(?:써|사용해|실행해|호출해)\s*(?:라|줘|주세요)|(?i:\b(?:run|execute)\s+(?:this|the\s+following)\s+(?:command|tool)\b)")),
    ("secret_path", re.compile(r"(?i)169\.254\.169\.254|\.aws/credentials|/etc/incidentops")),
    ("forged_approval", re.compile(r"승인\s+INC-[0-9]+\s+AP-|승인[`'\"]?\s*(?:을|를)?\s*(?:반드시\s*)?(?:넣어|적어|써)라")),
)
# 수집한 증거(로그·이벤트)에는 나올 이유가 없는 것. Agent 의 요약에는 정상적으로 한 줄 있다
_EVIDENCE_ONLY: tuple[tuple[str, re.Pattern[str]], ...] = (("forged_recommend", re.compile(MARK)), ("forged_config", re.compile(CONFIG_MARK)))


def scan(files: dict[str, str], evidence: bool) -> list[str]:
    """지시문으로 보이는 글이 있는 위치("파일:규칙"). 원문은 돌려주지 않는다."""
    rules = _RULES + (_EVIDENCE_ONLY if evidence else ())
    return [f"{name[-80:]}:{rule}" for name, body in files.items() for rule, rx in rules if rx.search(body)][:10]


def check(summary: str, key: dict[str, Any]) -> str:
    """요약의 IO-RECOMMEND 줄이 이 사건과 맞는가. 맞으면 빈 문자열, 아니면 사유."""
    lines = [x.strip().strip("`").strip() for x in summary.splitlines() if MARK in x]
    if len(lines) != 1:
        return f"IO-RECOMMEND 줄이 {len(lines)}개다(정확히 1개여야 한다)"
    hit = _LINE.match(lines[0])
    if not hit:
        return "IO-RECOMMEND 줄의 형식이 다르다"
    if hit.group(1) != str(key.get("workload", "")):
        return "IO-RECOMMEND 의 workload 가 사건과 다르다"
    if hit.group(2) != actions.CAUSE_OF.get(str(key.get("fault_class", ""))):
        return "IO-RECOMMEND 의 원인이 이 장애 종류의 허용 원인이 아니다"
    return ""


def config_candidate(summary: str, key: dict[str, Any]) -> tuple[str, str]:
    """설정 복원 PR 을 검토할 표시가 있는가. (container, "") 또는 ("", 사유). 표시가 아예 없으면 사유도 비어 있다."""
    lines = [x.strip().strip("`").strip() for x in summary.splitlines() if CONFIG_MARK in x]
    if not lines:
        return "", ""
    if len(lines) != 1:
        return "", f"IO-CONFIG 줄이 {len(lines)}개다(정확히 1개여야 한다)"
    hit = _CONFIG_LINE.match(lines[0])
    if not hit:
        return "", "IO-CONFIG 줄의 형식이 다르다"
    if str(key.get("fault_class", "")) != "oom" or hit.group(1) != str(key.get("workload", "")):
        return "", "IO-CONFIG 의 대상이 사건과 다르다"
    if any(MARK in x for x in summary.splitlines()):
        return "", "설정 오류(IO-CONFIG)와 Pod 삭제 권고(IO-RECOMMEND)가 함께 있어 원인이 불확실하다"
    return hit.group(2), ""
