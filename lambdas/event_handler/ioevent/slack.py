"""INC 에 연결할 수 없는 조사만 채널에 직접 게시한다(IncidentOps 봇, chat:write).

INC 가 확정된 사건의 예외는 상태 pending_notices 로 넘기고 Collector 가 게시한다(정식 스레드는 Collector 만 만든다).
토큰은 Secrets Manager 에서 읽고 로그·오류에 남기지 않는다.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Callable

API = "https://slack.com/api/chat.postMessage"


class SlackError(Exception):
    pass


def token_from_secret(client: Any, secret_id: str) -> str:
    raw = client.get_secret_value(SecretId=secret_id).get("SecretString") or ""
    raw = raw.strip()
    if raw.startswith("{"):
        try:
            raw = str(json.loads(raw).get("token", "")).strip()
        except ValueError as e:
            raise SlackError("Slack 비밀 형식 오류") from e
    if not raw:
        raise SlackError("Slack 토큰이 비어 있다")
    return raw


class Poster:
    """chat.postMessage 호출. token 은 처음 게시할 때 한 번만 읽는다(정상 사건에서는 읽지도 않는다)."""

    def __init__(self, token: Callable[[], str], channel: str, timeout: float = 10.0) -> None:
        self._token_fn = token
        self._token: str | None = None
        self._channel = channel
        self._timeout = timeout

    def post(self, text: str) -> str:
        if self._token is None:
            self._token = self._token_fn()
        body = json.dumps({"channel": self._channel, "text": text, "unfurl_links": False}).encode("utf-8")
        req = urllib.request.Request(API, data=body, method="POST", headers={
            "Content-Type": "application/json; charset=utf-8", "Authorization": "Bearer " + self._token})
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as r:  # noqa: S310 - 고정 https 주소
                data = json.loads(r.read().decode("utf-8"))
        except Exception as e:  # noqa: BLE001
            raise SlackError(f"Slack 호출 실패({type(e).__name__})") from None  # 원인 예외에 헤더가 남지 않게 끊는다
        if not data.get("ok"):
            raise SlackError(f"Slack 오류({data.get('error', 'unknown')})")
        return str(data.get("ts", ""))
