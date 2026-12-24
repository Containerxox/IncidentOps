"""공식 slack_sdk 로 Socket Mode 연결 하나를 유지한다(L8 에서 검증한 코드를 옮김). SDK 로그는 접속 URL·메시지가 섞일 수 있어 끈다."""

from __future__ import annotations

import json
import logging
import re
import time
from typing import Any

from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError
from slack_sdk.socket_mode.builtin import SocketModeClient
from slack_sdk.socket_mode.request import SocketModeRequest
from slack_sdk.socket_mode.response import SocketModeResponse

# 잠시 뒤 다시 해 볼 만한 오류. 그 밖의 Slack 오류(invalid_auth, missing_scope 등)는 설정 문제로 보고 멈춘다
TRANSIENT = {"no_error_code", "ratelimited", "internal_error", "fatal_error", "service_unavailable", "request_timeout", "team_added_to_org"}


class ConfigError(Exception):
    """사람이 고쳐야 하는 설정·인증 오류. 문장에 비밀값을 넣지 않는다."""


# ---- Slack 연결 ----
class _Backoff(Exception):
    pass


class _Client(SocketModeClient):
    """접속 URL 을 받을 때 오류를 나눈다. 일시 오류는 간격을 늘려 다시 하고, 설정 오류는 다시 하지 않는다."""

    fatal = ""
    error = ""
    _n = 0
    _next = 0.0

    def connect_to_new_endpoint(self, force: bool = False) -> None:
        try:
            super().connect_to_new_endpoint(force)
        except _Backoff:
            pass  # SDK 콜백 안에서 부를 수 있어 예외를 내보내지 않는다. SDK 의 상태 감시가 주기적으로 다시 부른다

    def issue_new_wss_url(self) -> str:
        if self.fatal or time.monotonic() < self._next:
            raise _Backoff()
        delay = 0.0
        try:
            url = str(self.web_client.apps_connections_open(app_token=self.app_token)["url"])
        except SlackApiError as e:
            code = str(e.response.get("error") or "")
            self.error = code if re.fullmatch(r"[a-z_]{1,60}", code) else "no_error_code"  # 5xx 의 HTML 응답 등
            if self.error not in TRANSIENT:
                self.fatal = self.error
            elif self.error == "ratelimited":
                h = e.response.headers or {}
                after = str(h.get("Retry-After") or h.get("retry-after") or "30")
                delay = float(after) if after.isdigit() else 30.0
        except Exception as e:  # noqa: BLE001 - 네트워크 오류. 원문에는 주소가 섞일 수 있어 종류만 남긴다
            self.error = type(e).__name__
        else:
            self._n, self.error = 0, ""
            return url
        self._n += 1
        self._next = time.monotonic() + max(delay, min(5.0 * 2 ** min(self._n - 1, 4), 60.0))
        raise _Backoff()


class SocketLink:
    """공식 SDK 로 연결 하나를 유지한다. 끊김 감지와 재연결은 SDK 가 한다."""

    def __init__(self, app_token: str, listener: Any, base_url: str | None = None, ping: float = 5) -> None:
        log = logging.Logger("slack")  # 전역 로거와 이어지지 않는다
        log.addHandler(logging.NullHandler())
        log.setLevel(logging.CRITICAL + 1)
        web = WebClient(timeout=10, logger=log, **({"base_url": base_url} if base_url else {}))
        self.l = listener
        self.c = _Client(app_token=app_token, web_client=web, logger=log, concurrency=1, ping_interval=ping,
                         on_message_listeners=[self._raw], on_error_listeners=[self._error])
        self.c.message_listeners.append(self._message)
        self.c.socket_mode_request_listeners.append(self._request)
        self._ready = ""
        self._why = ""

    def _raw(self, raw: str) -> None:
        if '"disconnect"' in raw[:4000]:
            try:
                d = json.loads(raw)
            except ValueError:
                return
            if d.get("type") == "disconnect":
                why = str(d.get("reason") or "")
                self._why = why if re.fullmatch(r"[a-z_]{1,40}", why) else "disconnect"

    def _error(self, e: Exception) -> None:
        self._why = type(e).__name__

    def _message(self, c: Any, message: dict[str, Any], raw: str | None = None) -> None:
        if message.get("type") == "hello":
            first = not self._ready
            self._ready = c.session_id() or ""
            why, self._why = self._why, ""
            self.l.hello("" if first else why or "connection_closed")

    def _request(self, c: Any, req: SocketModeRequest) -> None:
        self.l.receive(req.payload if req.type == "events_api" else None, lambda: c.send_socket_mode_response(SocketModeResponse(envelope_id=req.envelope_id)))

    def keep(self) -> None:
        """첫 연결만 직접 한다(SDK 의 재연결 감시는 첫 연결 뒤에 시작된다)."""
        if self.c.fatal:
            raise ConfigError(f"Slack App-level 토큰 또는 Socket Mode 설정 오류({self.c.fatal})")
        if not self.c.current_app_monitor_started:
            try:
                self.c.connect()
            except _Backoff:
                pass

    def up(self) -> bool:
        """hello 를 받은 연결만 정상으로 본다."""
        return bool(self._ready) and self.c.is_connected() and self.c.session_id() == self._ready

    def reason(self) -> str:
        return self.c.error or self._why or "connection_closed"

    def close(self) -> None:
        self.c.close()
