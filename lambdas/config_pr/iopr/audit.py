"""사건 번호별 감사 기록(S3 actions/pr/<INC>/). actions/ 는 보존 기간 없이 남는다. Object Lock 이 없으므로 변조 불가가 아니다.

  actions/pr/<INC>/claim.json               사건당 PR 1개 선점(생성 전용)
  actions/pr/<INC>/<action_id>.json         PR 하나의 현재 요약(조건부 갱신)
  actions/pr/<INC>/events/<시각>-<종류>-<id>.json   시간순 기록(생성 전용, 덮어쓰지 않는다)
  actions/pr/open/<대상 해시>.json           대상(파일·필드)별 진행 중 PR 1개. 끝나면 released 로 바꾼다(삭제하지 않는다)

모든 값은 마스킹해서 쓴다. 토큰·개인 키는 애초에 넣지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from typing import Any, Callable

from approver import mask, timeutil
from approver.state import mutate  # noqa: F401 - 재사용(propose·watch)
from approver.store import Precondition, Store

ROOT = "actions/pr/"
OPEN = ROOT + "open/"


# commit SHA·해시·요청 ID 는 숫자가 12자리 이어질 수 있어 계정 ID 마스킹에서 뺀다(값이 바뀌면 대조할 수 없다)
_IDENT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def safe(v: Any) -> Any:
    if isinstance(v, str):
        return v if _IDENT.fullmatch(v) else mask.text(v)
    if isinstance(v, dict):
        return {k: safe(e) for k, e in v.items()}
    if isinstance(v, (list, tuple)):
        return [safe(e) for e in v]
    return v


def encode(v: Any) -> bytes:
    return (json.dumps(safe(v), ensure_ascii=False, indent=2, default=str) + "\n").encode("utf-8")


def claim_key(inc: str) -> str:
    return f"{ROOT}{inc}/claim.json"


def record_key(inc: str, action_id: str) -> str:
    return f"{ROOT}{inc}/{action_id}.json"


def target_key(path: str, field: str) -> str:
    return OPEN + hashlib.sha256(f"{path}|{field}".encode()).hexdigest()[:16] + ".json"


class Audit:
    def __init__(self, store: Store, now: Callable[[], Any], run: dict[str, str]) -> None:
        self.store, self.now, self.run = store, now, run  # run: Lambda 요청 ID·log group·log stream

    def event(self, inc: str, kind: str, **data: Any) -> str:
        t = timeutil.iso(self.now())
        key = f"{ROOT}{inc}/events/{t.replace(':', '').replace('-', '')}-{kind}-{uuid.uuid4().hex[:8]}.json"
        self.store.put(key, encode({"incident_id": inc, "kind": kind, "at": t, "lambda": self.run, **data}), if_none_match=True)
        return key

    def create(self, key: str, value: dict[str, Any]) -> bool:
        try:
            self.store.put(key, encode(value), if_none_match=True)
            return True
        except Precondition:
            return False

    def load(self, key: str) -> tuple[dict[str, Any], str] | None:
        got = self.store.get(key)
        return None if got is None else (json.loads(got[0].decode("utf-8")), got[1])

    def update(self, key: str, fn: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
        for _ in range(5):
            got = self.load(key)
            if got is None:
                raise KeyError(key)
            rec, etag = got
            fn(rec)
            try:
                self.store.put(key, encode(rec), if_match=etag)
                return rec
            except Precondition:
                continue
        raise Precondition(f"갱신 경합: {key}")

    def lock(self, key: str, value: dict[str, Any]) -> str:
        """대상 선점. "" 이면 성공, 아니면 이미 잡은 사건 번호."""
        if self.create(key, value):
            return ""
        rec, etag = self.load(key)  # type: ignore[misc]
        if not rec.get("released"):
            return str(rec.get("incident_id") or "?")
        try:
            self.store.put(key, encode(value), if_match=etag)
            return ""
        except Precondition:
            return "?"

    def release(self, key: str, inc: str) -> None:
        got = self.load(key)
        if got and got[0].get("incident_id") == inc and not got[0].get("released"):
            self.update(key, lambda r: r.update({"released": True, "released_at": timeutil.iso(self.now())}))
