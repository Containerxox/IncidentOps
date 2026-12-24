"""복구 조치의 종류·허용 범위·식별자. L4(승인 요청)와 L5(실행)가 같이 쓴다.

조치는 Pod 1개 삭제 하나뿐이다. 대상 Pod 는 L4 가 EKS 상태에서 고른다. Agent 의 글에서 Pod 이름·명령을 읽지 않는다.

식별자
  - action_id(조치 식별자): sha256(INC | pod_delete | Pod 이름 | UID). 같은 조치는 한 번만 실행한다(actions/<INC>/<action_id>.json).
  - 승인 ID: "AP-" + action_id 앞 8자리. 사건·대상 Pod 마다 다르며 승인 문구에 넣는다.
  - plan_id(조치안 버전): sha256(action_id | 승인 요청 메시지 ts | 메시지 본문 해시 | 발생 번호).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from . import config

POD_DELETE = "pod_delete"
# 승인 검토 대상(장애 종류 -> 지금 Pod 에서 확인할 사유, Agent 가 쓰는 원인 토큰). agent/tests/auto_table.json 과 같아야 한다
REASON_OF = {"oom": "OOMKilled", "crash": "CrashLoopBackOff", "not-ready": "NotReady"}
CAUSE_OF = {"oom": "memory_leak", "crash": "recovered_waiting", "not-ready": "process_hung"}


@dataclass(frozen=True)
class Action:
    kind: str
    target: dict[str, str]  # pod, uid, reason
    action_id: str


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def action_id(inc: str, target: dict[str, str]) -> str:
    return sha256("|".join([inc, POD_DELETE, target["pod"], target["uid"]]))


def approval_id(aid: str) -> str:
    return "AP-" + aid[:8]


def phrase(inc: str, aid: str) -> str:
    return f"승인 {inc} {approval_id(aid)}"


def plan_id(aid: str, message_ts: str, message_sha: str, occurrence: int) -> str:
    return sha256(f"{aid}|{message_ts}|{message_sha}|{occurrence}")


def allowed(key: dict[str, Any], test_workloads: frozenset[str] = frozenset()) -> str | None:
    """이 사건에 Pod 삭제를 검토할 수 있는가. 허용이면 None, 아니면 거부 사유."""
    fc, wl = str(key.get("fault_class", "")), str(key.get("workload", ""))
    if fc not in REASON_OF:
        return f"이 장애 종류({fc or '없음'})는 Pod 삭제 대상이 아니다"
    if wl not in config.WORKLOADS and wl not in test_workloads:
        return f"허용하지 않는 workload 다: {wl[:60] or '없음'}"
    return None
