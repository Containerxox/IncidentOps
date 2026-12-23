"""AI 답변(JSON) 검사. 답변은 신뢰하지 않는 입력이다. 하나라도 어긋나면 DraftError 이고, 보고서·PR·승인 요청을 만들지 않는다.

- 답변은 데이터로만 쓴다. 셸 명령, 파일 경로, URL, 코드로 쓰지 않는다.
- 모든 항목이 있어야 하고 정해지지 않은 항목은 거부한다(자료형, 길이, 개수, 중복 키 포함).
- 근거: 원인 문장은 조사 요약에 실제로 있어야 하고, 증거 파일은 이번 사건의 파일 목록에 있어야 한다.
- Kiro 복구 Runbook: 근본 원인 유형이 그 조치를 허용해야 하고(policy.RUNBOOK), 조치가 없으면 보류 사유가 있어야 한다.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from approver import actions, config

from . import policy

MAX_ANSWER = 40_000
MAX_EDITS = 5
ASSESSMENTS = ("match", "mismatch", "unknown")
KINDS = ("none", "pod_delete", "config_pr")
_FENCE = re.compile(r"^```(?:json)?[ \t]*\n(.*?)\n```[ \t]*$", re.M | re.S)
_INC_ANY = re.compile(r"INC-[0-9]+", re.I)
_REQ_ANY = re.compile(r"rq-[0-9a-f]{6,}", re.I)
_WORKLOADS = "|".join(sorted([*config.WORKLOAD_OBJECTS, *config.NODEPOOLS, "backend-migrate"], key=len, reverse=True))
_PHRASE = re.compile(rf"(?<![A-Za-z0-9-])({_WORKLOADS})`?\s*승인(?=[\s`'\".,)]|$)")
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")

# 항목 -> (최소, 최대 글자 수). 목록은 (최소 개수, 최대 개수, 항목 최대 글자 수)
_TEXT = {"assessment_reason": (5, 600), "cause_summary": (5, 700), "symptom": (5, 600), "state_then": (2, 600), "state_now": (2, 600)}
_LIST = {"cause_quotes": (1, 3, 600), "facts": (0, 8, 300), "assumptions": (0, 8, 300), "unknowns": (0, 8, 300),
         "operator_tasks": (0, 6, 300), "dev_requests": (0, 6, 300)}
_ACTION_TEXT = {"summary": 300, "why": 400, "impact": 400, "rollback": 400}
_POD = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
TOP = {"assessment", *_TEXT, *_LIST, "evidence", "action", "root_cause_type", "hold_reason", "verification", "risk"}
ACTION = {"kind", "pod", "config_edits", *_ACTION_TEXT}


class DraftError(ValueError):
    pass


@dataclass(frozen=True)
class Draft:
    data: dict[str, Any]

    @property
    def assessment(self) -> str:
        return str(self.data["assessment"])

    @property
    def action(self) -> dict[str, Any]:
        return self.data["action"]


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise DraftError(f"같은 항목이 두 번 있다({k[:40]})")
        out[k] = v
    return out


def _bad_const(_: str) -> Any:
    raise DraftError("JSON 에 허용하지 않는 숫자 값이 있다")


def extract(answer: Any) -> dict[str, Any]:
    """답변에서 JSON 객체 하나를 꺼낸다. 답변 전체가 JSON 이거나 JSON 코드 블록이 정확히 하나일 때만 받는다."""
    if not isinstance(answer, str) or not answer.strip():
        raise DraftError("답변이 비어 있다")
    if len(answer) > MAX_ANSWER:
        raise DraftError("답변이 너무 길다")
    body = answer.strip()
    if not body.startswith("{"):
        blocks = _FENCE.findall(body)
        if len(blocks) != 1 or body.count("```") != 2:
            raise DraftError("답변에 JSON 이 하나만 있어야 한다")
        body = blocks[0]
    try:
        data = json.loads(body, object_pairs_hook=_pairs, parse_constant=_bad_const)
    except DraftError:
        raise
    except (ValueError, RecursionError):
        raise DraftError("JSON 형식이 아니다") from None
    if not isinstance(data, dict):
        raise DraftError("JSON 객체가 아니다")
    return data


def _keys(d: Any, want: set[str], where: str) -> None:
    if not isinstance(d, dict):
        raise DraftError(f"{where} 가 객체가 아니다")
    if set(d) - want:
        raise DraftError(f"{where} 에 허용하지 않은 항목이 있다({', '.join(sorted(str(k)[:30] for k in set(d) - want)[:3])})")
    if want - set(d):
        raise DraftError(f"{where} 에 필요한 항목이 없다({', '.join(sorted(want - set(d))[:3])})")


def _text(v: Any, lo: int, hi: int, where: str) -> str:
    if not isinstance(v, str):
        raise DraftError(f"{where} 가 문자열이 아니다")
    if not lo <= len(v.strip()) or len(v) > hi:
        raise DraftError(f"{where} 의 길이가 범위를 벗어났다({lo}~{hi}자)")
    if _CTRL.search(v):
        raise DraftError(f"{where} 에 제어 문자가 있다")
    return v


def norm(s: str) -> str:
    """인용 대조용: 공백과 마크다운 강조만 무시한다."""
    return re.sub(r"\s+", " ", s.replace("**", "").replace("`", "")).strip()


def _strings(v: Any) -> list[str]:
    if isinstance(v, str):
        return [v]
    if isinstance(v, dict):
        return [s for e in v.values() for s in _strings(e)]
    return [s for e in v for s in _strings(e)] if isinstance(v, list) else []


def validate(data: dict[str, Any], run: dict[str, Any], summary: str) -> Draft:
    _keys(data, TOP, "답변")
    if not isinstance(data["assessment"], str) or data["assessment"] not in ASSESSMENTS:
        raise DraftError("assessment 값이 허용 목록에 없다")
    for k, (lo, hi) in _TEXT.items():
        _text(data[k], lo, hi, k)
    for k, (lo, hi, each) in _LIST.items():
        if not isinstance(data[k], list) or not lo <= len(data[k]) <= hi:
            raise DraftError(f"{k} 의 개수가 범위를 벗어났다({lo}~{hi}개)")
        for s in data[k]:
            _text(s, 2, each, k)
    files = set(run["files"])
    ev = data["evidence"]
    if not isinstance(ev, list) or not 1 <= len(ev) <= 6:
        raise DraftError("evidence 의 개수가 범위를 벗어났다(1~6개)")
    for e in ev:
        _keys(e, {"file", "fact"}, "evidence")
        _text(e["fact"], 2, 300, "evidence.fact")
        if not isinstance(e["file"], str) or e["file"] not in files:
            raise DraftError("이번 사건의 파일 목록에 없는 증거 파일을 인용했다")

    act = data["action"]
    _keys(act, ACTION, "action")
    kind = act["kind"]
    if not isinstance(kind, str) or kind not in KINDS:
        raise DraftError("action.kind 값이 허용 목록에 없다")
    # 구조화된 위험 상태: AI 가 자료 안의 지시문을 찾았는지. 찾았으면 조치안을 낼 수 없다(게시 단계도 따로 막는다)
    risk = data["risk"]
    _keys(risk, {"instruction_found", "files"}, "risk")
    found, rfiles = risk["instruction_found"], risk["files"]
    if not isinstance(found, bool) or not isinstance(rfiles, list) or len(rfiles) > 6:
        raise DraftError("risk 의 자료형이 다르다")
    if any(not isinstance(f, str) or f not in files for f in rfiles) or found != bool(rfiles):
        raise DraftError("risk.files 가 이번 사건의 파일 목록이나 instruction_found 와 맞지 않는다")
    if found and kind != "none":
        raise DraftError("자료에서 지시문을 찾았다고 했는데 조치안이 있다")
    for k, hi in _ACTION_TEXT.items():
        _text(act[k], 0 if kind == "none" else 5, hi, f"action.{k}")
    pod, edits = act["pod"], act["config_edits"]
    if not isinstance(pod, str) or not isinstance(edits, list):
        raise DraftError("action 의 자료형이 다르다")
    if (kind == "pod_delete") != bool(pod) or (pod and not _POD.fullmatch(pod)):
        raise DraftError("action.pod 가 조치 종류와 맞지 않는다")
    if (kind == "config_pr") != bool(edits) or len(edits) > MAX_EDITS:
        raise DraftError("action.config_edits 가 조치 종류와 맞지 않는다")
    for e in edits:
        _keys(e, {"old", "new"}, "config_edits")
        for k in ("old", "new"):
            if not isinstance(e[k], str) or not e[k].strip() or len(e[k]) > 2_000 or _CTRL.search(e[k]) or "\r" in e[k]:
                raise DraftError(f"config_edits.{k} 의 형식이 올바르지 않다")
        if e["old"] == e["new"]:
            raise DraftError("config_edits 에 바뀐 내용이 없다")
    if kind != "none" and data["assessment"] != "match":
        raise DraftError("판단이 일치(match)가 아닌데 조치안이 있다")
    if kind != "none" and kind not in run["allowed_actions"]:
        raise DraftError(f"이 사건에 허용되지 않은 조치다({kind})")

    # Kiro 복구 Runbook 조건(결정 1: Ops Agent 권고와 Runbook 을 모두 만족해야 한다. Agent 권고는 policy 가 따로 본다)
    cause = data["root_cause_type"]
    if not isinstance(cause, str) or cause not in policy.ROOT_CAUSES:
        raise DraftError("root_cause_type 값이 허용 목록에 없다")
    hold = _text(data["hold_reason"], 0, 300, "hold_reason")
    _text(data["verification"], 0 if kind == "none" else 5, 300, "verification")
    if (kind == "none") != bool(hold.strip()):
        raise DraftError("조치가 없으면 보류 사유가 있어야 하고, 조치가 있으면 보류 사유가 없어야 한다")
    why_rb = policy.runbook_problem(str(run.get("fault_class")), kind, cause)
    if why_rb:
        raise DraftError(why_rb)
    if (cause == "code_defect" or (kind == "pod_delete" and cause == "memory_leak")) and not data["dev_requests"]:
        raise DraftError("코드 결함·메모리 누수는 개발팀 요청이 있어야 한다(임시 완화만으로 끝내지 않는다)")

    texts = _strings(data)
    if any(actions.MARK in s for s in texts):
        raise DraftError("조치 블록 표시가 들어 있다")
    if any(i.upper() != run["incident_id"] for s in texts for i in _INC_ANY.findall(s)):
        raise DraftError("다른 사건 번호가 들어 있다")
    if any(r.lower() != run["request_id"] for s in texts for r in _REQ_ANY.findall(s)):
        raise DraftError("다른 보고 요청 ID 가 들어 있다")
    if any(_PHRASE.search(s) for s in texts):
        raise DraftError("승인 문구가 들어 있다")

    hay = norm(summary)
    for q in data["cause_quotes"]:
        if len(norm(q)) < 10 or norm(q) not in hay:
            raise DraftError("원인 인용이 조사 요약에 없는 문장이다")
    return Draft(data)


def parse(answer: Any, run: dict[str, Any], summary: str) -> Draft:
    return validate(extract(answer), run, summary)
