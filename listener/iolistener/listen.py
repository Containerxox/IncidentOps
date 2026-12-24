"""작업 순서: 수신(SDK 스레드)은 걸러내기 -> S3 기록 -> ACK 만 하고, 전달은 작업 스레드 하나가 순서대로 한다.

- Slack 이 이벤트를 다시 보내 준다고 믿지 않는다. 연결될 때마다 승인을 기다리는 스레드를 한 번씩 확인한다.
- 연결이 정상이면 Slack·S3 를 주기적으로 조회하지 않는다. 1분 넘게 끊긴 동안에만 1분마다 조회한다.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any, Callable

from approver import mask
from approver.slack import SlackError
from approver.store import Unavailable

from .dispatch import Dispatcher, classify
from .link import ConfigError

DOWN_AFTER = 60.0  # 이 시간 넘게 연결이 없으면 조회로 전환한다
POLL_EVERY = 60.0
RETRY_EVERY = 60.0
_AUTH = ("invalid_auth", "not_authed", "account_inactive", "token_revoked", "token_expired", "missing_scope", "not_allowed_token_type")


class Listener:
    def __init__(self, dispatcher: Dispatcher, emit: Callable[..., None], clock: Callable[[], float] = time.monotonic) -> None:
        self.d, self.emit, self.clock = dispatcher, emit, clock
        self.link: Any = None
        self.wake, self.stop = threading.Event(), threading.Event()
        self.hellos: deque[str] = deque()
        self.sweep_at: float | None = None  # 저장·조회에 실패해 스레드를 다시 확인할 시각
        self.resumed = self.ever = self.polling = False
        self.down_since: float | None = clock()
        self.last_poll = float("-inf")

    def receive(self, payload: Any, ack: Callable[[], None]) -> None:
        """기록이 끝난 뒤에만 ACK 한다. L5 호출은 기다리지 않는다."""
        kind, info = classify(payload, self.d.channel)
        if kind == "approval":
            try:
                self.d.record(info["ts"], info["thread_ts"], "event", info["event_id"])
            except Unavailable as e:
                self.sweep_at = self.clock()  # ACK 하지 않는다. 스레드 확인으로도 찾는다
                self.wake.set()
                self.emit(step="listen", result="save_failed", reason=mask.cut(mask.err(e), 120))
                return
        elif kind == "ignored":
            self.emit(step="listen", result="ignored", approval_ts=info["ts"], reason=info["reason"])
        try:
            ack()
        except Exception as e:  # noqa: BLE001 - 기록은 끝났다. 다시 오면 중복으로 거른다
            self.emit(step="listen", result="ack_failed", reason=type(e).__name__)
        self.wake.set()

    def hello(self, reason: str) -> None:
        self.hellos.append(reason)
        self.wake.set()

    def tick(self) -> None:
        now = self.clock()
        self._connection(now)
        if self.sweep_at is not None and self.sweep_at <= now:
            self.sweep_at = None
            self._sweep("recheck")
        self.d.run_due()

    def _connection(self, now: float) -> None:
        if self.hellos:
            reason = ""
            while self.hellos:
                reason = self.hellos.popleft()
            first, self.ever, self.down_since, self.polling = not self.ever, True, None, False
            self.emit(step="listen", result="connected" if first else "reconnected", reason=reason)
            self._sweep("startup" if first else "reconnect")  # 연결된 뒤에 확인해야 그 사이의 승인을 놓치지 않는다
        elif not self.link.up():
            if self.down_since is None:
                self.down_since = now
                if self.ever:
                    self.emit(step="listen", result="lost", reason=self.link.reason())
            if now - self.down_since >= DOWN_AFTER and now - self.last_poll >= POLL_EVERY:
                if not self.polling:
                    self.polling = True
                    self.emit(step="listen", result="polling_started", reason=self.link.reason())
                self.last_poll = now
                self._sweep("poll")

    def _sweep(self, source: str) -> None:
        try:
            if not self.resumed:
                self.d.resume()
                self.resumed = True
            self.d.sweep(source)
        except SlackError as e:
            code = str(e).rsplit(": ", 1)[-1]
            if code in _AUTH:
                raise ConfigError(f"Slack 봇 토큰 또는 권한 오류({code})") from None
            self._again(e)
        except (Unavailable, ValueError, KeyError) as e:
            self._again(e)

    def _again(self, e: Exception) -> None:
        self.sweep_at = self.clock() + RETRY_EVERY
        self.emit(step="listen", result="sweep_failed", reason=mask.cut(mask.err(e), 120))

    def run(self) -> None:
        """멈추라는 신호가 올 때까지 돈다. 설정 오류면 ConfigError 로 끝난다."""
        while not self.stop.is_set():
            self.link.keep()
            self.tick()
            self.wake.wait(1.0)
            self.wake.clear()
