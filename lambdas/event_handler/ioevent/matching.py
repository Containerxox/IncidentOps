"""조사(task_id)와 사건(INC) 매칭.

강한 근거(Kiro 실행으로 이어질 수 있는 것)는 두 가지뿐이다.
  1. linked     : 열린 상태 중 task_id 가 이미 이 조사로 확정된 것이 정확히 1개(앞선 이벤트에서 webhook_id 로 확정).
  2. webhook_id : 웹훅 응답에서 Collector 가 남긴 후보(webhook_response_id)가 이벤트의 task_id 와 **정확히 같다**.
                  같다는 사실이 "그 응답 ID 가 실제 조사 ID 였다"는 확인이다. 같지 않으면 후보는 근거가 아니다.
그 밖의 단서는 후보 표시(사람 확인용)로만 쓰고 상태에 연결하지 않는다(2026-12-20 사용자 결정).
  - 본문(body): 조사 요약에 INC 번호가 하나만 나와도 강한 근거가 아니다.
  - 시간 근접(time): 웹훅 시각과 조사 생성 시각이 가까워도 근거가 아니다.

이전 발생 차단
  - 상태 키가 쿨다운 뒤 새 INC 로 바뀌면, 이전 INC 의 조사는 새 상태의 task_id·webhook_response_id 와 같을 수 없으므로 연결되지 않는다.
  - 조사가 사건보다 먼저 만들어졌으면(created_at < opened_at - 허용 오차) 연결하지 않는다.
  - 같은 INC 의 재발(reopen_count > 0)은 매칭은 하되 Kiro 를 부르지 않는다(processor). Collector 는 재발 때 조사를 새로 시작하지 않으므로
    이 조사는 이전 발생의 것이다.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from . import timeutil
from .events import InvestigationEvent

INC_RE = re.compile(r"(?<![A-Za-z0-9])INC-[0-9]{3,}(?![0-9])")

STRONG = "strong"
NONE = "none"
CONFLICT = "conflict"
METHOD_WEBHOOK_ID = "webhook_id"


@dataclass
class Match:
    kind: str
    key: str = ""
    incident_id: str = ""
    method: str = ""
    reason: str = ""
    newly_linked: bool = False
    candidates: list[dict[str, Any]] = field(default_factory=list)


def incidents_in(text: str) -> list[str]:
    return sorted(set(INC_RE.findall(text or "")))


def _too_early(ev: InvestigationEvent, st: dict[str, Any], skew: int) -> bool:
    opened = timeutil.parse(st.get("opened_at"))
    return bool(ev.created_at and opened and ev.created_at < opened - timedelta(seconds=skew))


def find(ev: InvestigationEvent, states: list[tuple[str, dict[str, Any]]], skew_seconds: int) -> Match:
    linked = [(k, s) for k, s in states if s.get("task_id") == ev.task_id]
    if len(linked) > 1:
        return Match(CONFLICT, reason="같은 task_id 가 연결된 사건이 여러 개다",
                     candidates=[{"incident_id": s.get("incident_id"), "source": "task_id"} for _, s in linked])
    if linked:
        k, s = linked[0]
        if s.get("match_method") != METHOD_WEBHOOK_ID:
            return Match(NONE, reason="기존 연결 방법을 신뢰할 수 없다(match_method≠webhook_id)",
                         candidates=[{"incident_id": s.get("incident_id"), "source": "task_id"}])
        if _too_early(ev, s, skew_seconds):
            return Match(NONE, reason="조사가 사건 생성보다 먼저 만들어졌다(이전 발생)")
        return Match(STRONG, key=k, incident_id=str(s.get("incident_id")), method=METHOD_WEBHOOK_ID)

    cands = [(k, s) for k, s in states if s.get("webhook_response_id") == ev.task_id]
    if len(cands) > 1:
        return Match(CONFLICT, reason="웹훅 응답 ID 가 같은 사건이 여러 개다",
                     candidates=[{"incident_id": s.get("incident_id"), "source": "webhook_id"} for _, s in cands])
    if cands:
        k, s = cands[0]
        if s.get("task_id") not in (None, ""):
            return Match(CONFLICT, reason="후보 사건에 이미 다른 조사가 연결돼 있다",
                         candidates=[{"incident_id": s.get("incident_id"), "source": "webhook_id"}])
        if _too_early(ev, s, skew_seconds):
            return Match(NONE, reason="조사가 사건 생성보다 먼저 만들어졌다(이전 발생)")
        return Match(STRONG, key=k, incident_id=str(s.get("incident_id")), method=METHOD_WEBHOOK_ID, newly_linked=True)

    return Match(NONE, reason="신뢰할 수 있는 매칭 근거가 없다(웹훅 응답 ID 불일치·없음)")


def hints(ev: InvestigationEvent, states: list[tuple[str, dict[str, Any]]], summary: str | None,
          window_seconds: int) -> list[dict[str, Any]]:
    """사람이 확인할 때 참고할 후보(미확정). 연결 근거로 쓰지 않는다."""
    current = {str(s.get("incident_id")) for _, s in states}
    out: list[dict[str, Any]] = []
    for inc in incidents_in(summary or ""):
        out.append({"incident_id": inc, "source": "body", "current": inc in current})
    if ev.created_at:
        for _, s in states:
            inv = s.get("investigation") if isinstance(s.get("investigation"), dict) else {}
            sent = timeutil.parse(inv.get("finished_at")) if inv else None
            if s.get("task_id") in (None, "") and sent and abs((ev.created_at - sent).total_seconds()) <= window_seconds:
                out.append({"incident_id": s.get("incident_id"), "source": "time", "current": True})
    return out
