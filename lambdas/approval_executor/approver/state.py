"""사건 상태 객체(state/open/<key>.json, schema 1) 읽기·조건부 갱신. L4 `ioevent/state.py` 의 공통 부분 사본이다. L4 의 승인 요청(propose.py)도 이 모듈을 쓴다.

형식은 Collector `internal/incident/state.go` 와 golden 파일(testdata/state_v1*.json)이 정한다.
- 상태를 dict 그대로 읽고 L5 가 맡은 필드만 고친다. 다른 구성 요소가 쓴 필드와 모르는 필드는 그대로 남는다.
- Go State 는 최상위의 모르는 필드만 보존한다(중첩 객체 안의 모르는 키는 Collector 가 다시 쓸 때 사라진다).
  그래서 thread·report·pending_action·last_action 에는 Go 구조체에 있는 키만 쓰고, L5 전용 기록은 최상위 `approval_executor` 에 둔다.

approver 가 쓰는 필드: thread, report(requested·bound·skipped·failed), pending_action, last_action,
approval_executor(전용: 승인 요청 판단, 조치안 버전, 실행 중 표시).
"""

from __future__ import annotations

import json
import random
import time
from typing import Any, Callable

from .store import Precondition, Store, Unavailable

STATE_PREFIX = "state/open/"
MAX_ATTEMPTS = 6


class Gone(Exception):
    """상태 객체가 없어졌다(키가 바뀜)."""


class Conflict(Unavailable):
    """조건부 쓰기 경합이 계속돼 갱신하지 못했다."""


class Abort(Exception):
    """갱신 함수가 다시 확인한 결과 진행하면 안 된다고 판단했다(쓰지 않는다)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def decode(data: bytes) -> dict[str, Any]:
    st = json.loads(data.decode("utf-8"))
    if not isinstance(st, dict) or st.get("schema") != 1:
        raise ValueError("schema 1 상태 객체가 아니다")
    return st


def encode(st: dict[str, Any]) -> bytes:
    return (json.dumps(st, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def load_open(store: Store) -> list[tuple[str, dict[str, Any]]]:
    """열린 사건 표지를 모두 읽는다. 읽을 수 없는 객체가 하나라도 있으면 판단을 멈춘다(그 객체가 매칭 대상일 수 있다)."""
    out: list[tuple[str, dict[str, Any]]] = []
    for key in store.list(STATE_PREFIX):
        if not key.endswith(".json"):
            continue
        obj = store.get(key)
        if obj is None:
            continue  # 목록과 읽기 사이에 바뀜(Collector 는 지우지 않지만 대비)
        try:
            out.append((key, decode(obj[0])))
        except ValueError as e:
            raise Unavailable(f"상태 객체 해석 실패: {key}") from e
    return out


def mutate(store: Store, key: str, fn: Callable[[dict[str, Any]], bool],
           sleep: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    """조건부 갱신 루프. fn 이 True 를 돌려주면 If-Match 로 쓴다. 412 면 다시 읽고 fn 을 처음부터 다시 적용한다."""
    for attempt in range(MAX_ATTEMPTS):
        if attempt:
            sleep(random.uniform(0.02, 0.05 * (2 ** attempt)))
        obj = store.get(key)
        if obj is None:
            raise Gone(key)
        st = decode(obj[0])
        if not fn(st):
            return st
        try:
            store.put(key, encode(st), if_match=obj[1])
            return st
        except Precondition:
            continue
    raise Conflict(f"조건부 갱신 경합 소진: {key}")


# ---- L5 전용 기록 ----

def l5(st: dict[str, Any]) -> dict[str, Any]:
    ax = st.get("approval_executor")
    if not isinstance(ax, dict):
        ax = {}
        st["approval_executor"] = ax
    return ax


def obj(st: dict[str, Any], name: str) -> dict[str, Any]:
    """중첩 객체를 dict 로 읽는다(없거나 null 이면 빈 dict, 상태는 바꾸지 않는다)."""
    v = st.get(name)
    return v if isinstance(v, dict) else {}
