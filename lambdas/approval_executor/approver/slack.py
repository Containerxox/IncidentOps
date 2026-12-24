"""Slack 읽기·게시(IncidentOps 봇 토큰: channels:history, chat:write).

수신기가 넘긴 값은 믿지 않으므로 승인 요청·승인 메시지는 이 모듈로 직접 다시 읽는다(conversations.replies).
- conversations.replies 의 ts 는 스레드 루트나 스레드 안 메시지 어느 쪽이든 받는다 [확인: Slack 문서].
- 수정된 메시지에는 edited{user, ts} 가 붙는다 [확인]. 삭제된 메시지는 목록에서 빠지거나 subtype 이 붙는다고 보고 둘 다 "없음"으로 처리한다.
- 내부(사내 제작) 앱은 2025-05 의 rate limit 축소 대상이 아니다 [확인: Slack changelog]. 429 는 재시도하지 않고 실패로 돌려준다.
토큰은 Secrets Manager 에서 처음 쓸 때 한 번 읽고, 로그·오류에 남기지 않는다.
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any, Callable

from . import http

API = "https://slack.com/api/"
PAGE_LIMIT = 200
MAX_PAGES = 20  # 스레드 메시지 4,000개 초과면 판단을 멈춘다


class SlackError(Exception):
    pass


def token_from_secret(client: Any, secret_id: str) -> str:
    raw = (client.get_secret_value(SecretId=secret_id).get("SecretString") or "").strip()
    if raw.startswith("{"):
        try:
            raw = str(json.loads(raw).get("token", "")).strip()
        except ValueError as e:
            raise SlackError("Slack 비밀 형식 오류") from e
    if not raw:
        raise SlackError("Slack 토큰이 비어 있다")
    return raw


def link(channel: str, ts: str) -> str:
    """메시지 링크(slack.com/archives 주소는 로그인한 작업 공간으로 이동한다 [추정])."""
    return f"https://slack.com/archives/{channel}/p{ts.replace('.', '')}"


class Client:
    def __init__(self, token: Callable[[], str], timeout: float = 10.0) -> None:
        self._token_fn = token
        self._token: str | None = None
        self._timeout = timeout

    def _headers(self) -> dict[str, str]:
        if self._token is None:
            self._token = self._token_fn()
        return {"Authorization": "Bearer " + self._token}

    def _check(self, r: http.Response, method: str) -> dict[str, Any]:
        if r.status == 429:
            raise SlackError(f"{method}: rate limited")
        data = r.json()
        if r.status != 200 or not isinstance(data, dict):
            raise SlackError(f"{method}: HTTP {r.status}")
        if not data.get("ok"):
            raise SlackError(f"{method}: {data.get('error', 'unknown')}")
        return data

    def thread(self, channel: str, ts: str) -> list[dict[str, Any]]:
        """ts 가 속한 스레드의 모든 메시지(루트 포함, 오래된 순)."""
        out: list[dict[str, Any]] = []
        cursor = ""
        for _ in range(MAX_PAGES):
            q = {"channel": channel, "ts": ts, "limit": str(PAGE_LIMIT), "inclusive": "true"}
            if cursor:
                q["cursor"] = cursor
            try:
                r = http.call("GET", API + "conversations.replies?" + urllib.parse.urlencode(q),
                              headers=self._headers(), timeout=self._timeout)
            except http.TransportError as e:
                raise SlackError(f"conversations.replies: {e}") from None
            data = self._check(r, "conversations.replies")
            out.extend(m for m in data.get("messages") or [] if isinstance(m, dict))
            cursor = str(((data.get("response_metadata") or {}).get("next_cursor")) or "")
            if not data.get("has_more") and not cursor:
                break
            if not cursor:
                raise SlackError("conversations.replies: has_more 인데 cursor 가 없다")
        else:
            raise SlackError("conversations.replies: 페이지 수 초과")
        seen: dict[str, dict[str, Any]] = {}
        for m in out:
            seen.setdefault(str(m.get("ts", "")), m)  # 페이지 경계 중복 제거
        return sorted(seen.values(), key=lambda m: ts_key(str(m.get("ts", ""))))

    def post(self, channel: str, thread_ts: str, text: str) -> str:
        body = {"channel": channel, "text": text, "unfurl_links": False, "unfurl_media": False}
        if thread_ts:  # 비어 있으면 새 스레드의 루트
            body["thread_ts"] = thread_ts
        try:
            r = http.call("POST", API + "chat.postMessage", headers=self._headers(), body=body, timeout=self._timeout)
        except http.TransportError as e:
            raise SlackError(f"chat.postMessage: {e}") from None
        return str(self._check(r, "chat.postMessage").get("ts", ""))


def ts_key(ts: str) -> tuple[int, int]:
    """Slack ts("1734577200.000100")를 비교 가능한 값으로. 형식이 틀리면 가장 작은 값."""
    a, _, b = ts.partition(".")
    if not (a.isdigit() and b.isdigit()):
        return (-1, -1)
    return (int(a), int(b))
