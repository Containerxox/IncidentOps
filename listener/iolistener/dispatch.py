"""승인 메시지 하나를 L5 에 한 번 전달한다. 처리 기록은 S3(actions/listener/<채널>_<ts>.json)에 둔다.

- 기록은 If-None-Match 로 만들고, L5 를 부르기 전에 If-Match 로 sending 으로 바꾼다. 같은 승인을 두 번 부르지 않는다
  (수신기가 잠시 둘이 돼도 한쪽만 이긴다).
- sending 인 채로 다시 켜지면 결과를 모르는 것이므로 다시 부르지 않는다.
- 확실히 실행되지 않은 경우(429, 연결 실패)에만 승인 유효 시간 안에서 다시 전달한다.
- 승인자, 사건 ID, 승인 ID, 유효 시간, 대상은 L5 가 직접 다시 검증한다. 여기서 거르는 것은 소음을 줄이기 위한 것이다.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from typing import Any, Callable

from approver import actions, config, mask, timeutil
from approver.rules import _EXACT_PHRASE
from approver.slack import ts_key
from approver.state import load_open, obj
from approver.store import Precondition, Unavailable

PREFIX = "actions/listener/"
MAX_TRIES = 30  # 429·연결 실패로 다시 전달하는 최대 횟수(1분 간격)
RETRY_GAP = timedelta(seconds=60)
NOT_VISIBLE = (2.0, 5.0, 15.0)  # 이벤트는 왔는데 스레드 조회에 아직 글이 없을 때 [가정]
WINDOW = config.Config.approval_window_seconds  # L5 의 승인 유효 시간. 판정은 L5 가 하고, 여기서는 다시 전달을 멈출 때만 쓴다
_TS = re.compile(r"^[0-9]{9,11}\.[0-9]{6}$")
_EVENT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class CallError(Exception):
    """L5 호출이 성공하지 않았다. outcome: throttled | not_sent | rejected | unknown."""

    def __init__(self, text: str, outcome: str) -> None:
        super().__init__(text)
        self.outcome = outcome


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
    info = {"event_id": eid if _EVENT_ID.match(eid) else "", "ts": ts if _TS.match(ts) else "",
            "thread_ts": thread if _TS.match(thread) else "", "incident_id": hit.group(1), "approval_id": hit.group(2)}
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


def visible(msgs: list[dict[str, Any]], ts: str) -> bool | None:
    """True: 지금도 사람이 쓴 수정되지 않은 승인 문구다. False: 바뀌었다. None: 조회에 아직 없다."""
    m = next((m for m in msgs if str(m.get("ts")) == ts), None)
    if m is None:
        return None
    return bool(_EXACT_PHRASE.match(str(m.get("text") or "").strip()) and m.get("user") and not m.get("bot_id")
                and not m.get("subtype") and not m.get("edited"))


def candidates(msgs: list[dict[str, Any]], after_ts: str, inc: str, approval_id: str) -> list[str]:
    """승인 요청 뒤의, 그 사건·승인 ID 의 승인 메시지 ts(오래된 순)."""
    out = []
    for m in msgs:
        ts = str(m.get("ts", ""))
        hit = _EXACT_PHRASE.match(str(m.get("text") or "").strip())
        if hit and (hit.group(1), hit.group(2)) == (inc, approval_id) and ts_key(ts) > ts_key(after_ts) and visible(msgs, ts):
            out.append(ts)
    return out


class Dispatcher:
    def __init__(self, store: Any, slack: Any, invoke: Callable[[dict[str, str]], dict[str, Any]], channel: str,
                 emit: Callable[..., None], now: Callable[[], datetime] = timeutil.now) -> None:
        self.store, self.slack, self.invoke, self.channel, self.emit, self.now = store, slack, invoke, channel, emit, now
        self.due: dict[str, datetime] = {}  # 승인 ts -> 다시 볼 시각
        self.looks: dict[str, int] = {}  # 승인 ts -> 스레드에서 찾지 못한 횟수

    def key(self, ts: str) -> str:
        return f"{PREFIX}{self.channel}_{ts}.json"

    def record(self, ts: str, thread_ts: str, source: str, event_id: str = "") -> bool:
        """처음 본 승인이면 기록하고 True. 조회·저장 오류는 Unavailable."""
        body = {"status": "waiting", "ts": ts, "thread_ts": thread_ts, "source": source, "event_id": event_id, "tries": 0,
                "received_at": timeutil.iso(self.now())}
        try:
            self.store.put(self.key(ts), _json(body), if_none_match=True)
        except Precondition:
            self.emit(step="approval", result="duplicate", approval_ts=ts, source=source)
            return False
        self.due[ts] = self.now()
        self.emit(step="approval", result="received", approval_ts=ts, thread_ts=thread_ts, source=source, event_id=event_id)
        return True

    def run_due(self) -> None:
        for ts in [t for t, at in sorted(self.due.items()) if at <= self.now()]:
            del self.due[ts]
            try:
                self.forward(ts)
            except Exception as e:  # noqa: BLE001 - 조회·기록 실패: L5 를 부르기 전이거나 sending 기록이 남는다. 나중에 다시 본다
                self.emit(step="approval", result="error", approval_ts=ts, reason=mask.cut(mask.err(e), 120))
                self.due[ts] = self.now() + RETRY_GAP

    def forward(self, ts: str) -> str:
        got = self.store.get(self.key(ts))
        if got is None:
            return "gone"
        rec = json.loads(got[0].decode("utf-8"))
        if rec["status"] != "waiting":
            return str(rec["status"])
        at = timeutil.parse(rec.get("retry_at"))
        if at is not None and at > self.now():
            self.due[ts] = at
            return "retry_wait"
        etag = got[1]

        def mark(status: str, **kw: Any) -> str:
            nonlocal etag
            rec.update({"status": status, "at": timeutil.iso(self.now()), **kw})
            etag = self.store.put(self.key(ts), _json(rec), if_match=etag)
            self.emit(step="approval", result=status, approval_ts=ts, thread_ts=rec["thread_ts"], **kw)
            return status

        try:
            # 다시 전달하는 승인은 유효 시간까지만 보낸다. 처음 찾은 승인은 늦었더라도 한 번 보내 L5 가 사유를 알리게 한다
            if rec["tries"] and self.now().timestamp() - ts_key(ts)[0] > WINDOW:
                return mark("expired")
            seen = visible(self.slack.thread(self.channel, rec["thread_ts"]), ts)
            if seen is None:
                n = self.looks.get(ts, 0)
                if n < len(NOT_VISIBLE):
                    self.looks[ts] = n + 1
                    self.due[ts] = self.now() + timedelta(seconds=NOT_VISIBLE[n])
                    return "not_visible"
            if not seen:
                return mark("ignored", reason="스레드에 유효한 승인이 없다(수정·삭제됨)")
            mark("sending", tries=rec["tries"] + 1)
            try:
                r = self.invoke({"op": "execute", "channel": self.channel, "thread_ts": rec["thread_ts"]})
            except CallError as e:
                if e.outcome not in ("throttled", "not_sent"):
                    return mark(e.outcome, reason=str(e))
                if rec["tries"] >= MAX_TRIES:
                    return mark("gave_up", reason=str(e))
                self.due[ts] = self.now() + RETRY_GAP
                return mark("waiting", retry_at=timeutil.iso(self.due[ts]), reason=str(e))
            return mark("answered", l5_result=str(r.get("result"))[:20], lambda_request_id=str(r.get("lambda_request_id", ""))[:128])
        except Precondition:
            return "taken"  # 다른 수신기가 이어받았다

    def sweep(self, source: str) -> None:
        """승인을 기다리는 사건의 스레드를 한 번씩 확인한다(끊긴 동안 온 승인)."""
        for _, st in load_open(self.store):
            pa, th = obj(st, "pending_action"), obj(st, "thread")
            if st.get("status") != "open" or not pa or th.get("status") != "posted" or th.get("channel") != self.channel:
                continue
            msgs = self.slack.thread(self.channel, str(th["ts"]))
            for ts in candidates(msgs, str(pa["message_ts"]), str(st["incident_id"]), actions.approval_id(str(pa["action_id"]))):
                if self.store.get(self.key(ts)) is None:
                    self.record(ts, str(th["ts"]), source)

    def resume(self) -> None:
        """시작할 때 한 번: 기다리던 기록은 다시 보고, 보내던 중이던 기록은 다시 보내지 않는다고 남긴다."""
        for key in self.store.list(f"{PREFIX}{self.channel}_"):
            got = self.store.get(key)
            if got is None:
                continue
            rec = json.loads(got[0].decode("utf-8"))
            if rec.get("status") == "waiting":
                self.due[str(rec["ts"])] = self.now()
            elif rec.get("status") == "sending":
                rec.update({"status": "unknown", "reason": "이전 전달의 결과를 알 수 없다(다시 부르지 않는다)"})
                try:
                    self.store.put(key, _json(rec), if_match=got[1])
                except (Precondition, Unavailable):
                    continue
                self.emit(step="approval", result="unknown", approval_ts=rec["ts"], reason=rec["reason"])


def _json(data: Any) -> bytes:
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
