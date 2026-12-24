"""조사(task_id)와 사건(INC) 매칭.

강한 근거(복구 승인 요청으로 이어질 수 있는 것)는 세 가지뿐이다. 위에서부터 본다.
  1. linked       : 열린 상태 중 task_id 가 이미 이 조사로 확정된 것이 정확히 1개(앞선 이벤트에서 webhook_id·reference_id 로 확정).
  2. webhook_id   : 웹훅 응답에서 Collector 가 남긴 후보(webhook_response_id)가 이벤트의 task_id 와 **정확히 같다**.
                    같다는 사실이 "그 응답 ID 가 실제 조사 ID 였다"는 확인이다. 같지 않으면 후보는 근거가 아니다.
  3. reference_id : 1·2 가 없을 때만. GetBacklogTask 로 읽은 작업이 reference_problems 의 조건을 **모두** 만족할 때
                    (2026-12-23 사용자 승인 R1, docs/L4_REFERENCE_MATCHING_PLAN.md §4). 웹훅 응답에 조사 ID 가 없어서(V2) 추가했다.
그 밖의 단서는 후보 표시(사람 확인용)로만 쓰고 상태에 연결하지 않는다(2026-12-20 사용자 결정).
  - 본문(body): 조사 요약에 INC 번호가 하나만 나와도 강한 근거가 아니다.
  - 시간 근접(time): 웹훅 시각과 조사 생성 시각이 가까워도 근거가 아니다.

이전 발생 차단
  - 상태 키가 쿨다운 뒤 새 INC 로 바뀌면, 이전 INC 의 조사는 새 상태의 task_id·webhook_response_id 와 같을 수 없으므로 연결되지 않는다.
  - 조사가 사건보다 먼저 만들어졌으면(created_at < opened_at - 허용 오차) 연결하지 않는다.
  - 같은 INC 의 재발(reopen_count > 0)은 매칭은 하되 승인 요청을 만들지 않는다(processor). Collector 는 재발 때 조사를 새로 시작하지 않으므로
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
METHOD_REFERENCE_ID = "reference_id"
TRUSTED_METHODS = (METHOD_WEBHOOK_ID, METHOD_REFERENCE_ID)
INC_FULL_RE = re.compile(r"INC-[0-9]{3,}")  # fullmatch 로만 쓴다($ 는 끝 줄바꿈 앞에서도 맞는다)


@dataclass
class Match:
    kind: str
    key: str = ""
    incident_id: str = ""
    method: str = ""
    reason: str = ""
    newly_linked: bool = False
    candidates: list[dict[str, Any]] = field(default_factory=list)
    reference_allowed: bool = False  # True 면 연결 근거가 아예 없는 경우다: reference 조회를 시도해도 된다
    task: dict[str, Any] | None = None  # reference_id 일 때 조회한 작업(선점 직전 재확인에 다시 쓴다)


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
        if s.get("match_method") not in TRUSTED_METHODS:
            return Match(NONE, reason="기존 연결 방법을 신뢰할 수 없다(match_method 가 webhook_id·reference_id 가 아니다)",
                         candidates=[{"incident_id": s.get("incident_id"), "source": "task_id"}])
        if _too_early(ev, s, skew_seconds):
            return Match(NONE, reason="조사가 사건 생성보다 먼저 만들어졌다(이전 발생)")
        return Match(STRONG, key=k, incident_id=str(s.get("incident_id")), method=str(s.get("match_method")))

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

    return Match(NONE, reason="신뢰할 수 있는 매칭 근거가 없다(웹훅 응답 ID 불일치·없음)", reference_allowed=True)


def _http_ok(v: Any) -> bool:
    return isinstance(v, int) and 200 <= v < 300


def investigation_problems(st: dict[str, Any]) -> list[str]:
    """조건 7: Webhook 이 한 번만 보내졌고 성공했다(재시도된 Webhook 은 조사가 2개일 수 있다, R3)."""
    inv = st.get("investigation") if isinstance(st.get("investigation"), dict) else {}
    out = []
    if inv.get("status") != "sent":
        out.append("Webhook 성공 기록이 없다(investigation.status≠sent)")
    if not _http_ok(inv.get("http_status")):
        out.append("Webhook 응답 코드가 2xx 가 아니다")
    if inv.get("attempts") != 1:
        out.append(f"Webhook 전송 횟수가 1회가 아니다(attempts={inv.get('attempts')})")
    return out


def reference_problems(ev: InvestigationEvent, task: dict[str, Any], st: dict[str, Any] | None, *,
                       agent_space_id: str, reference_system: str, skew_seconds: int, max_delay_seconds: int) -> list[str]:
    """reference_id 연결 조건(L4_REFERENCE_MATCHING_PLAN §4 의 9개 + 사건 열림·웹훅 응답 ID 충돌 없음). 빈 목록 = 모두 통과."""
    out: list[str] = []
    # 1. 같은 Agent Space·같은 작업·조사 유형
    if task.get("agent_space_id") != agent_space_id or ev.agent_space_id != agent_space_id:
        out.append("1: Agent Space 가 다르다")
    if task.get("task_id") != ev.task_id:
        out.append("1: 조회한 작업 ID 가 이벤트 task_id 와 다르다")
    if task.get("task_type") != "INVESTIGATION":
        out.append("1: 작업 유형이 INVESTIGATION 이 아니다")
    # 2. 다른 작업에 합쳐진·중복 작업이 아니다
    if task.get("primary_task_id") not in (None, "") or task.get("has_linked_tasks") is True:
        out.append("2: 다른 작업과 연결된(합쳐진) 작업이다")
    # 3. reference 출처와 INC 형식(전체 일치)
    ref = task.get("reference_id")
    if task.get("reference_system") != reference_system:
        out.append("3: reference.system 이 Webhook 출처가 아니다")
    if not isinstance(ref, str) or not INC_FULL_RE.fullmatch(ref):
        out.append("3: reference.referenceId 가 INC 번호 형식이 아니다")
        return out  # 이후 조건은 INC 번호가 있어야 볼 수 있다
    # 4. 제목이 Collector 형식
    if not str(task.get("title") or "").startswith(f"[{ref}] "):
        out.append("4: 제목이 [INC 번호] 로 시작하지 않는다")
    if st is None:
        out.append("5: 같은 INC 번호의 열린 사건 표지가 정확히 하나가 아니다")
        return out
    # 5. 사건 번호 일치(호출한 쪽이 정확히 1개를 골랐다) + 사건이 열려 있다
    if st.get("incident_id") != ref:
        out.append("5: 사건 번호가 다르다")
    if st.get("status") != "open":
        out.append("5: 사건이 열려 있지 않다(종료된 사건)")
    # 6. 아직 다른 조사와 연결되지 않았다, Collector 가 남긴 응답 ID 후보와 충돌하지 않는다
    if st.get("task_id") not in (None, ""):
        out.append("6: 사건에 이미 다른 조사가 연결돼 있다")
    wr = st.get("webhook_response_id")
    if wr not in (None, "") and wr != ev.task_id:
        out.append("6: 웹훅 응답 ID 후보가 이 조사와 다르다")
    # 7. Webhook 성공·1회
    out += ["7: " + p for p in investigation_problems(st)]
    # 8. 작업 생성 시각이 이번 Webhook 전송 창 안
    created = task.get("created_at")
    inv = st.get("investigation") if isinstance(st.get("investigation"), dict) else {}
    sent = timeutil.parse(inv.get("finished_at"))
    opened = timeutil.parse(st.get("opened_at"))
    if created is None or sent is None or opened is None:
        out.append("8: 작업 생성·Webhook 완료·사건 생성 시각 중 없는 값이 있다")
    else:
        if created < opened - timedelta(seconds=skew_seconds):
            out.append("8: 작업이 사건 생성보다 먼저 만들어졌다(이전 발생)")
        if created < sent - timedelta(seconds=skew_seconds):
            out.append("8: 작업이 이번 Webhook 전송보다 먼저 만들어졌다")
        if created > sent + timedelta(seconds=max_delay_seconds):
            out.append("8: 작업이 Webhook 전송 뒤 너무 늦게 만들어졌다")
        if ev.created_at is not None and abs((ev.created_at - created).total_seconds()) > skew_seconds:
            out.append("8: 이벤트의 조사 생성 시각과 작업 생성 시각이 다르다")
    # 9. 설명에 사건 번호와 사건 키가 함께 있다(같은 번호가 다른 키에 쓰인 경우 차단)
    key_path = st.get("key_path")
    if not isinstance(key_path, str) or not key_path or f"Incident {ref} key={key_path}" not in str(task.get("description") or ""):
        out.append("9: 작업 설명에 사건 번호·사건 키가 없다")
    return out


def by_reference(ev: InvestigationEvent, task: dict[str, Any], states: list[tuple[str, dict[str, Any]]], *,
                 agent_space_id: str, reference_system: str, skew_seconds: int, max_delay_seconds: int) -> Match:
    ref = task.get("reference_id")
    same = [(k, s) for k, s in states if isinstance(ref, str) and s.get("incident_id") == ref]
    if len(same) > 1:
        return Match(CONFLICT, reason="같은 INC 번호의 사건 표지가 여러 개다",
                     candidates=[{"incident_id": s.get("incident_id"), "source": "reference"} for _, s in same])
    k, s = same[0] if same else ("", None)
    probs = reference_problems(ev, task, s, agent_space_id=agent_space_id, reference_system=reference_system,
                               skew_seconds=skew_seconds, max_delay_seconds=max_delay_seconds)
    if probs:
        cand = [{"incident_id": ref, "source": "reference", "current": s is not None}] if isinstance(ref, str) else []
        kind = CONFLICT if any(p.startswith("6: 사건에 이미") for p in probs) else NONE
        return Match(kind, reason="reference 조건 불충족: " + "; ".join(probs)[:400], candidates=cand)
    return Match(STRONG, key=k, incident_id=str(ref), method=METHOD_REFERENCE_ID, newly_linked=True, task=task)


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
