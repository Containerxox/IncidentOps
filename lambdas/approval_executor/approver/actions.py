"""조치 블록(IO-ACTION) 해석과 식별자 계산. Kiro(L8) 보고서 양식이 이 형식을 그대로 따른다.

조치 블록(보고서 안 한 줄, 기계 판독용. 운영자가 입력하는 값이 아니다)
  IO-ACTION kind=pod_delete pod=<이름> uid=<UID> reason=<waiting/terminated reason 또는 NotReady> action_id=<64자리>
  IO-ACTION kind=pr_merge pr=<번호> head_sha=<40자리> diff_hash=<64자리> argo_app=<앱> action_id=<64자리>

식별자 두 가지를 구분한다.
  - action_id(조치 식별자): sha256(INC | 종류 | 대상 식별자). 같은 조치는 한 번만 실행한다(actions/<INC>/<action_id>.json).
      Pod 삭제 = Pod 이름·UID, PR 병합 = PR 번호·head SHA·diff 해시.
  - plan_id(조치안 버전): sha256(action_id | 등록한 메시지 ts | 메시지 본문 해시 | 발생 번호). 같은 조치라도 새 메시지로 다시 등록하면
    버전이 바뀐다. 승인은 등록된 현재 버전과 그 확인 메시지 뒤에 달린 것만 인정한다.
diff 해시: PR files API 의 각 파일을 "status<TAB>filename<TAB>blob sha" 한 줄로 만들어 파일명 순으로 정렬하고 "\n" 으로 이은 sha256.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

MARK = "IO-ACTION"
INC_RE = re.compile(r"(?<![A-Za-z0-9])INC-[0-9]{3,}(?![0-9])")
REQUEST_RE = re.compile(r"(?<![A-Za-z0-9])rq-[0-9a-f]{16}(?![0-9a-f])")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_VALUES = {
    "pod": re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"),
    "uid": re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
    "reason": re.compile(r"^[A-Za-z]{1,64}$"),
    "pr": re.compile(r"^[1-9][0-9]{0,8}$"),
    "head_sha": re.compile(r"^[0-9a-f]{40}$"),
    "diff_hash": _HEX64,
    "argo_app": re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"),
    "action_id": _HEX64,
}
KEYS = {
    "pod_delete": ("pod", "uid", "reason", "action_id"),
    "pr_merge": ("pr", "head_sha", "diff_hash", "argo_app", "action_id"),
}
_PHRASE = re.compile(r"^\s*`?([A-Za-z0-9][A-Za-z0-9-]{0,62}) 승인`?\s*$")


class BlockError(ValueError):
    pass


@dataclass(frozen=True)
class Action:
    kind: str
    target: dict[str, str]  # action_id 를 뺀 대상 값(pending_action.target 에 그대로 기록)
    action_id: str


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def action_id(inc: str, kind: str, target: dict[str, str]) -> str:
    if kind == "pod_delete":
        parts = [target["pod"], target["uid"]]
    elif kind == "pr_merge":
        parts = [target["pr"], target["head_sha"], target["diff_hash"]]
    else:
        raise BlockError(f"알 수 없는 조치 종류: {kind}")
    return sha256("|".join([inc, kind, *parts]))


def plan_id(aid: str, message_ts: str, message_sha: str, occurrence: int) -> str:
    return sha256(f"{aid}|{message_ts}|{message_sha}|{occurrence}")


def diff_hash(files: list[dict[str, Any]]) -> str:
    lines = sorted(f"{f.get('status')}\t{f.get('filename')}\t{f.get('sha')}" for f in files)
    return sha256("\n".join(lines))


def _block_line(line: str) -> str:
    s = line.strip()
    while s.startswith("`"):
        s = s[1:]
    while s.endswith("`"):
        s = s[:-1]
    return s.strip()


def parse(text: str, inc: str) -> Action | None:
    """보고서 본문에서 조치 블록을 읽는다. 없으면 None(보고 전용). 둘 이상이거나 형식이 틀리면 BlockError."""
    if text.count(MARK) == 0:
        return None
    if text.count(MARK) > 1:
        raise BlockError("조치 블록이 둘 이상이다")
    lines = [_block_line(x) for x in text.splitlines() if MARK in x]
    line = lines[0]
    if not line.startswith(MARK + " "):
        raise BlockError("조치 블록은 줄 맨 앞에 있어야 한다")
    fields: dict[str, str] = {}
    for tok in line[len(MARK):].split():
        k, sep, v = tok.partition("=")
        if not sep or not k or k in fields:
            raise BlockError(f"조치 블록 항목 오류: {k or tok[:20]}")
        fields[k] = v
    kind = fields.pop("kind", "")
    if kind not in KEYS:
        raise BlockError(f"허용하지 않는 조치 종류: {kind[:30]}")
    if set(fields) != set(KEYS[kind]):
        raise BlockError("조치 블록 항목이 종류와 맞지 않는다")
    for k, v in fields.items():
        if not _VALUES[k].match(v):
            raise BlockError(f"조치 블록 값 형식 오류: {k}")
    given = fields.pop("action_id")
    aid = action_id(inc, kind, fields)
    if given != aid:
        raise BlockError("조치 블록의 action_id 가 대상 값으로 계산한 값과 다르다")
    return Action(kind, fields, aid)


def human_part(text: str) -> str:
    return "\n".join(x for x in text.splitlines() if MARK not in x)


def text_problems(text: str, action: Action, workload: str) -> list[str]:
    """사람이 읽는 본문과 조치 블록이 같은 작업을 가리키는지 확인한다(하나라도 있으면 등록하지 않는다)."""
    human = human_part(text)
    out: list[str] = []
    t = action.target
    if action.kind == "pod_delete":
        if t["pod"] not in human:
            out.append("본문에 삭제할 Pod 이름이 없다")
        if "Pod" not in human or "삭제" not in human:
            out.append("본문에 Pod 삭제라는 조치 설명이 없다")
    else:
        if f"#{t['pr']}" not in human:
            out.append(f"본문에 PR #{t['pr']} 표시가 없다")
        if t["head_sha"][:7] not in human:
            out.append("본문에 PR head SHA(앞 7자리)가 없다")
    phrases = [m.group(1) for m in (_PHRASE.match(x) for x in human.splitlines()) if m]
    if workload not in phrases:
        out.append(f"본문에 승인 문구 '{workload} 승인' 안내가 없다")
    if any(p != workload for p in phrases):
        out.append("본문에 다른 workload 의 승인 문구가 있다")
    return out


def allowed(key: dict[str, Any], kind: str, argo_app: str | None = None) -> str | None:
    """사건 종류에 허용된 조치인가. 허용이면 None, 아니면 거부 사유."""
    fc, wl = str(key.get("fault_class", "")), str(key.get("workload", ""))
    if fc == "signal":
        return "서비스 신호(signal) 사건은 원인 보고만 한다(조치 없음)"
    if fc in ("node-not-ready", "node-pressure", "karpenter-limit"):
        if kind == "pod_delete":
            return "노드·Karpenter 사건에는 Pod 삭제를 허용하지 않는다"
        apps = {"karpenter-config"}
    elif fc == "http-probe":
        apps = {"parking-guardian", "monitoring-config"}
    else:
        apps = {"parking-guardian"}
    if kind == "pr_merge" and argo_app not in apps:
        return f"이 사건({fc})에 허용된 Argo 앱이 아니다: {argo_app}"
    if kind == "pod_delete" and not wl:
        return "사건 키에 workload 가 없다"
    return None


def deployments(key: dict[str, Any]) -> list[str]:
    """Pod 삭제 대상이 될 수 있는 Deployment(사건 키의 workload)."""
    wl = str(key.get("workload", ""))
    return [wl] if wl else []
