"""④ 승인 감지: Slack Socket Mode 이벤트를 받아 기존 승인 전달(approvals.one)을 부른다.

- 이벤트는 "지금 확인하라"는 신호다. 스레드를 다시 읽고 L5 를 부르는 일과 중복 방지는 모두 approvals.one 이 한다.
- 수신과 전달을 나눈다. 수신(SDK 스레드)은 걸러내기 → 파일 저장(fsync) → ACK 만 하고, 전달은 작업 스레드 하나가 순서대로 한다.
  이벤트·재연결 확인·끊긴 동안의 조회가 모두 같은 작업 스레드와 같은 처리 기록을 쓰므로 같은 승인을 두 번 부르지 않는다.
- Slack 이 이벤트를 다시 보내 준다고 믿지 않는다. 연결될 때마다 등록된 정식 스레드를 한 번씩 확인한다.
- 연결이 정상이면 Slack·S3 를 주기적으로 조회하지 않는다. 1분 넘게 끊긴 동안에만 1분마다 조회한다.
- SDK 로그에는 접속 URL 이나 메시지가 섞일 수 있어 모두 끄고, 정해진 오류 코드만 기록한다.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from collections import deque
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable

from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError
from slack_sdk.socket_mode.builtin import SocketModeClient
from slack_sdk.socket_mode.request import SocketModeRequest
from slack_sdk.socket_mode.response import SocketModeResponse

from approver import timeutil
from approver.rules import _EXACT_PHRASE

from . import approvals
from .audit import AuditError, Trail
from .settings import ConfigError, Paths, Settings, read_json, write_json

DOWN_AFTER = 60.0  # 이 시간 넘게 연결이 없으면 조회로 전환한다
POLL_EVERY = 60.0
RETRY_EVERY = 60.0  # 조회 실패·저장 실패 뒤 같은 사건을 다시 볼 때까지
MAX_RETRIES = 30
NOT_VISIBLE = (2.0, 5.0, 15.0)  # 이벤트는 왔는데 스레드 조회에 아직 글이 없을 때 [가정]
HOLD = timedelta(minutes=10)  # 등록(감시 파일)보다 먼저 온 승인을 붙들고 있는 시간 [가정]
HOLD_EVERY = 5.0
_TS = re.compile(r"^[0-9]{10}\.[0-9]{6}$")
_EVENT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# 잠시 뒤 다시 해 볼 만한 오류. 그 밖의 Slack 오류(invalid_auth, missing_scope 등)는 설정 문제로 보고 멈춘다
TRANSIENT = {"no_error_code", "ratelimited", "internal_error", "fatal_error", "service_unavailable", "request_timeout", "team_added_to_org"}
Emit = Callable[..., None]


def classify(payload: Any, channel: str) -> tuple[str, dict[str, str]]:
    """이벤트 하나를 나눈다: approval | ignored(승인 문구지만 대상이 아님) | other(승인과 무관). 네트워크를 쓰지 않는다."""
    p = payload if isinstance(payload, dict) else {}
    ev = p.get("event")
    if p.get("type") != "event_callback" or not isinstance(ev, dict) or ev.get("type") != "message":
        return "other", {}
    changed = ev.get("subtype") == "message_changed" and isinstance(ev.get("message"), dict)
    m = ev["message"] if changed else ev
    hit = _EXACT_PHRASE.match(str(m.get("text") or "").strip())
    if not hit:
        return "other", {}
    eid, ts, thread = str(p.get("event_id") or ""), str(m.get("ts") or ""), str(m.get("thread_ts") or "")
    info = {"event_id": eid if _EVENT_ID.match(eid) else "", "ts": ts if _TS.match(ts) else "", "thread_ts": thread if _TS.match(thread) else "",
            "event_time": str(p.get("event_time") or "")[:20], "workload": hit.group(1)}
    if ev.get("channel") != channel:
        return "ignored", {**info, "reason": "다른 채널"}
    if changed or m.get("edited"):
        return "ignored", {**info, "reason": "수정된 메시지"}
    if m.get("bot_id") or not m.get("user"):
        return "ignored", {**info, "reason": "사람이 쓴 글이 아니다"}
    if m.get("subtype"):
        return "ignored", {**info, "reason": "일반 메시지가 아니다"}
    if not info["event_id"] or not info["ts"]:
        return "ignored", {**info, "reason": "이벤트 형식 오류"}
    if not info["thread_ts"] or info["thread_ts"] == info["ts"]:
        return "ignored", {**info, "reason": "스레드 밖의 글"}
    return "approval", info


class Listener:
    """수신함(state/inbox)과 작업 순서. 연결 방법(link)은 밖에서 받는다."""

    def __init__(self, s: Settings, c: Any, paths: Paths, emit: Emit, clock: Callable[[], float] = time.monotonic) -> None:
        self.s, self.c, self.p, self.emit, self.clock = s, c, paths, emit, clock
        self.link: Any = None
        self.inbox = paths.state / "inbox"
        self.inbox.mkdir(mode=0o700, exist_ok=True)
        for t in self.inbox.glob("*.tmp"):  # 저장 도중 꺼진 흔적. ACK 를 보내지 않았고, 연결되면 스레드에서 다시 찾는다
            t.unlink()
        self.wake, self.stop = threading.Event(), threading.Event()
        self.ignored: deque[dict[str, str]] = deque(maxlen=200)
        self.hellos: deque[str] = deque()
        self.unsaved = threading.Event()  # 저장하지 못한 승인이 있다: 이벤트 대신 스레드를 확인한다
        self.recheck: list[float] = []  # 스레드를 확인할 시각
        self.known = {f.name for f in (paths.state / "watch").glob("rq-*.json")}  # 시작할 때 있던 사건은 연결된 뒤 한꺼번에 확인한다
        self.ever = False  # 이 프로세스에서 한 번이라도 연결됐는가
        self.down_since: float | None = clock()
        self.lost_noted = False
        self.polling = False
        self.last_poll = float("-inf")
        self.due: dict[str, float] = {}  # 요청 ID → 다시 볼 시각
        self.fails: dict[str, int] = {}
        self.wait: dict[str, tuple[int, float]] = {}  # 수신 파일 이름 → (시도 횟수, 다시 볼 시각)
        self.noted: set[str] = set()

    # ---- 수신(SDK 스레드) ----
    def receive(self, payload: Any, ack: Callable[[], None]) -> None:
        """저장이 끝난 뒤에만 ACK 한다. L5 호출은 기다리지 않는다."""
        kind, info = classify(payload, self.s.slack_channel)
        if kind == "approval":
            try:
                f = self._file(info)
                if not f.exists():
                    write_json(f, {**info, "received_at": timeutil.iso(timeutil.now())})
            except OSError as e:
                self.unsaved.set()
                self.wake.set()
                self.emit(step="listen", result="inbox_save_failed", reason=type(e).__name__)
                return
        elif kind == "ignored":
            self.ignored.append(info)
        try:
            ack()
        except Exception as e:  # noqa: BLE001 - 저장은 끝났다. 다시 오면 중복으로 거른다
            self.emit(step="listen", result="ack_failed", reason=type(e).__name__)
        self.wake.set()

    def _file(self, info: dict[str, str]) -> Path:
        return self.inbox / f"{info['ts']}-{hashlib.sha256(info['event_id'].encode()).hexdigest()[:16]}.json"

    def hello(self, reason: str) -> None:
        self.hellos.append(reason)
        self.wake.set()

    # ---- 기록 ----
    def _conn(self, outcome: str, **kw: Any) -> None:
        """사건과 무관한 연결 기록. 저장하지 못해도 승인 처리는 계속한다(L5 호출 기록은 따로 지킨다)."""
        try:
            Trail(self.p.audit / f"connection-{timeutil.now():%Y%m}.jsonl", {}).write("slack", "result", check="connection", outcome=outcome, **kw)
        except AuditError as e:
            self.emit(step="listen", result="audit_failed", reason=str(e))
        self.emit(step="listen", result=outcome, **kw)

    def _trail(self, w: dict[str, Any]) -> Trail:
        return Trail(self.p.audit / f"{w['request_id']}.jsonl", {"incident_id": w["incident_id"], "request_id": w["request_id"]})

    def _note_open(self, outcome: str, **kw: Any) -> None:
        for w in self._watches("watch"):
            try:
                self._trail(w).write("slack", "result", check="connection", outcome=outcome, **kw)
            except AuditError as e:
                self.emit(step="listen", result="audit_failed", reason=str(e))

    def _watches(self, folder: str) -> list[dict[str, Any]]:
        out = []
        for f in sorted((self.p.state / folder).glob("rq-*.json")):
            try:
                w = read_json(f)
            except (OSError, ValueError):
                w = None
            if w:
                out.append(w)
        return out

    def _find(self, folder: str, thread: str) -> dict[str, Any] | None:
        return next((w for w in self._watches(folder) if w.get("thread_ts") == thread), None)

    # ---- 작업 스레드 ----
    def tick(self) -> None:
        now = self.clock()
        self._connection(now)
        self._drain_ignored()
        self._inbox(now)
        for rid in [r for r, t in self.due.items() if t <= now]:
            del self.due[rid]
            self._one(rid, "retry")

    def _connection(self, now: float) -> None:
        if self.hellos:
            reason = ""
            while self.hellos:
                reason = self.hellos.popleft()
            first, self.ever, self.down_since = not self.ever, True, None
            self._conn("connected" if first else "reconnected", reason=reason)
            if not first:
                self._note_open("reconnected", reason=reason)
            if self.polling:
                self._conn("polling_stopped")
            self.polling = self.lost_noted = False
            self._sweep("startup" if first else "reconnect")  # 연결된 뒤에 확인해야 그 사이의 승인을 놓치지 않는다
        elif not self.link.up():
            if self.down_since is None:
                self.down_since = now
            if self.ever and not self.lost_noted and now > self.down_since:
                self.lost_noted = True
                self._conn("lost", reason=self.link.reason())
                self._note_open("lost", reason=self.link.reason())
            if now - self.down_since >= DOWN_AFTER and now - self.last_poll >= POLL_EVERY:
                if not self.polling:
                    self.polling = True
                    self._conn("polling_started", reason=self.link.reason())
                self.last_poll = now
                self._sweep("poll")
        if self.unsaved.is_set():
            self.unsaved.clear()
            self.recheck += [now, now + RETRY_EVERY]  # 방금 쓴 글이 아직 조회되지 않을 수 있어 한 번 더 본다
        if any(t <= now for t in self.recheck):
            self.recheck = [t for t in self.recheck if t > now]
            self._sweep("recheck")
        # 등록되기 전에 끊겼다면 그때 쓴 승인을 놓쳤을 수 있다. 새로 등록된 사건은 처음 한 번만 확인한다(폴더 목록만 보므로 Slack 조회는 사건당 1회)
        names = {f.name for f in (self.p.state / "watch").glob("rq-*.json")}
        for n in sorted(names - self.known):
            self._one(n.removesuffix(".json"), "registered")
        self.known = names

    def _sweep(self, source: str) -> None:
        """등록된 사건의 정식 스레드만 한 번씩 확인한다."""
        for f in sorted((self.p.state / "watch").glob("rq-*.json")):
            self._one(f.stem, source)

    def _one(self, rid: str, source: str, events: dict[str, list[str]] | None = None) -> str:
        r = approvals.safe_one(self.s, self.c, self.p, self.p.state / "watch" / f"{rid}.json", source=source, events=events)
        if r in ("retry_later", "retry_wait"):  # 횟수와 유효 시간은 approvals.one 이 지킨다. 여기서는 기록된 시각에 다시 볼 뿐이다
            self.fails.pop(rid, None)
            self.due[rid] = self.clock() + approvals.retry_in(read_json(self.p.state / "watch" / f"{rid}.json"))
        elif r.startswith("실패"):
            self.fails[rid] = self.fails.get(rid, 0) + 1
            if self.fails[rid] <= MAX_RETRIES:
                self.due[rid] = self.clock() + RETRY_EVERY
            else:
                self.emit(step="approvals", result="gave_up", request_id=rid)
        else:
            self.fails.pop(rid, None)
            self.due.pop(rid, None)
        if r not in ("waiting", "gone"):
            self.emit(step="approvals", request_id=rid, source=source, result=r)
        return r

    def _drain_ignored(self) -> None:
        while self.ignored:
            i = self.ignored.popleft()
            rec = {"event_id": i["event_id"], "approval_ts": i["ts"], "event_time": i["event_time"], "reason": i["reason"]}
            w = self._find("watch", i["thread_ts"]) or self._find("closed", i["thread_ts"])
            if w is None:
                self._conn("event_ignored", **rec)
                continue
            try:
                self._trail(w).write("slack", "received", check="approval_event", outcome="ignored", **rec)
            except AuditError as e:
                self.emit(step="listen", result="audit_failed", reason=str(e))

    def _inbox(self, now: float) -> None:
        groups: dict[str, list[tuple[Path, dict[str, Any]]]] = {}
        for f in sorted(self.inbox.glob("*.json")):
            if self.wait.get(f.name, (0, 0.0))[1] > now:
                continue
            try:
                ev = read_json(f)
            except (OSError, ValueError):
                ev = None
            if ev is None:  # 원자적으로 저장하므로 정상적으로는 생기지 않는다. 스레드를 확인해 대신한다
                f.unlink(missing_ok=True)
                self.recheck.append(now)
                continue
            groups.setdefault(str(ev["thread_ts"]), []).append((f, ev))
        for thread, items in groups.items():
            try:
                self._thread(now, thread, items)
            except (AuditError, OSError) as e:  # 기록하지 못했다: L5 를 부르지 않고 수신 파일을 남겨 다시 본다
                self.emit(step="listen", result="audit_failed", reason=type(e).__name__)
                for f, _ in items:
                    self._later(f, now, RETRY_EVERY)

    def _later(self, f: Path, now: float, delay: float) -> None:
        self.wait[f.name] = (self.wait.get(f.name, (0, 0.0))[0] + 1, now + delay)

    def _done(self, f: Path) -> None:
        f.unlink(missing_ok=True)
        self.wait.pop(f.name, None)
        self.noted.discard(f.name)

    def _thread(self, now: float, thread: str, items: list[tuple[Path, dict[str, Any]]]) -> None:
        w = self._find("watch", thread)
        if w is None:
            old = self._find("closed", thread)
            for f, ev in items:
                if old is not None:
                    dup = ev["ts"] in old["handled"]
                    self._received(old, f, ev, "duplicate" if dup else "ignored", "이미 처리한 승인이다" if dup else "이미 끝난 사건이다")
                    self._done(f)
                elif timeutil.now() - (timeutil.parse(str(ev["received_at"])) or timeutil.now()) > HOLD:
                    self._conn("event_ignored", event_id=ev["event_id"], approval_ts=ev["ts"], event_time=ev["event_time"], reason="등록되지 않은 스레드")
                    self._done(f)
                else:
                    self._later(f, now, HOLD_EVERY)
            return
        todo: list[tuple[Path, dict[str, Any]]] = []
        for f, ev in items:
            if ev["workload"] != w["workload"]:
                self._received(w, f, ev, "ignored", "다른 워크로드의 승인 문구")
                self._done(f)
            elif w["handled"].get(ev["ts"], {}).get("status") not in (None, "sending"):
                self._received(w, f, ev, "duplicate", "이미 처리한 승인이다")
                self._done(f)
            else:
                self._received(w, f, ev, "accepted", "")
                todo.append((f, ev))
        if not todo:
            return
        events: dict[str, list[str]] = {}
        for _, ev in todo:
            events.setdefault(ev["ts"], []).append(ev["event_id"])
        rid = w["request_id"]
        r = self._one(rid, "event", events)
        after = (read_json(self.p.state / "watch" / f"{rid}.json") or read_json(self.p.state / "closed" / f"{rid}.json") or w)["handled"]
        for f, ev in todo:
            tries = self.wait.get(f.name, (0, 0.0))[0]
            if ev["ts"] in after:
                self._done(f)
            elif r.startswith("실패"):
                if tries >= MAX_RETRIES:
                    self._received(w, f, ev, "ignored", "여러 번 확인하지 못했다", again=True)
                    self._done(f)
                else:
                    self._later(f, now, RETRY_EVERY)
            elif r in ("closed", "gone"):
                self._received(w, f, ev, "ignored", "사건이 끝났거나 조치안이 바뀌었다", again=True)
                self._done(f)
            elif tries < len(NOT_VISIBLE):
                self._later(f, now, NOT_VISIBLE[tries])
            else:
                self._received(w, f, ev, "ignored", "스레드에 유효한 승인이 없다(수정·삭제됐거나 확인 메시지보다 앞선다)", again=True)
                self._done(f)

    def _received(self, w: dict[str, Any], f: Path, ev: dict[str, Any], outcome: str, reason: str, again: bool = False) -> None:
        """이벤트를 받았다는 기록. L5 를 부른 기록(started·executed)과 다르다."""
        if f.name in self.noted and not again and outcome == "accepted":
            return
        self._trail(w).write("slack", "received", check="approval_event", outcome=outcome, reason=reason, event_id=ev["event_id"], approval_ts=ev["ts"],
                             event_time=ev["event_time"], received_at=ev["received_at"])
        self.noted.add(f.name)

    def run(self) -> None:
        """멈추라는 신호가 올 때까지 돈다. 설정 오류면 ConfigError 로 끝난다."""
        while not self.stop.is_set():
            self.link.keep()
            self.tick()
            self.wake.wait(1.0)
            self.wake.clear()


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

    def __init__(self, app_token: str, listener: Listener, base_url: str | None = None, ping: float = 5) -> None:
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


def serve(s: Settings, make: Callable[[], Any], paths: Paths, emit: Emit, stop: threading.Event | None = None, link: Callable[..., Any] = SocketLink) -> None:
    """설정 오류가 나면 비밀을 한 번 다시 읽는다. 토큰이 바뀌었으면(교체) 이어서 하고, 그대로면 멈춘다."""
    used: tuple[str, str] | None = None
    while True:
        c = make()
        tokens = c.slack_tokens()
        l = Listener(s, c, paths, emit)
        if stop is not None:
            l.stop = stop
        l.link = link(tokens[1], l)
        try:
            l.run()
            return
        except ConfigError as e:
            l._conn("config_error", reason=str(e))
            if tokens == used or make().slack_tokens() == tokens:
                raise
            used = tokens
            emit(step="listen", result="token_reloaded")
        finally:
            l.link.close()
