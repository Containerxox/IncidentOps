"""④ 승인 전달: 등록이 끝난 사건의 정식 스레드에서 승인 문구를 찾으면 L5 execute 를 한 번 부른다. 언제 볼지는 listen.py 가 정한다.

Kiro 는 승인을 판정하지 않는다. 승인자, 유효 시간, 대상은 L5 가 직접 다시 검증한다.
중복 방지: 부르기 전에 승인 메시지 ts 를 파일에 sending 으로 남긴다. 다시 켜졌을 때 sending 이 남아 있으면 결과를 모르는 것이므로
다시 부르지 않고 멈춘다. 확실히 실행되지 않은 경우(429, 연결 실패)에만 승인 유효 시간 안에서 같은 승인을 다시 전달한다.
다시 부를 수 있는 시각(retry_at)도 같은 파일에 남긴다. 어느 경로로 불려도, 재시작한 뒤에도 그 전에는 L5 를 부르지 않는다.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

from approver import config, mask, timeutil
from approver.rules import _EXACT_PHRASE
from approver.slack import SlackError, ts_key
from approver.state import obj
from approver.store import Unavailable

from . import incident
from .audit import AuditError, Trail
from .clients import CallError
from .incident import Stop
from .publish import l5_note
from .settings import ConfigError, Paths, Settings, read_json, write_json

FINAL = ("executed", "failed", "external", "uncertain", "previous")
MAX_TRIES = 30  # 429·연결 실패로 다시 전달하는 최대 횟수(승인마다 센다. 1분 간격이면 승인 유효 시간 30분과 같다)
RETRY_GAP = timedelta(seconds=60)
KEEP = timedelta(hours=24)
WINDOW = config.Config.approval_window_seconds  # L5 의 승인 유효 시간(초). 판정은 L5 가 하고, 여기서는 다시 전달을 멈출 때만 쓴다
_AUTH = ("invalid_auth", "not_authed", "account_inactive", "token_revoked", "token_expired", "missing_scope", "not_allowed_token_type")


def candidates(msgs: list[dict[str, Any]], confirm_ts: str, workload: str) -> list[str]:
    """확인 메시지 뒤에 사람이 쓴, 수정되지 않은 승인 문구의 ts(오래된 순)."""
    out = []
    for m in msgs:
        hit = _EXACT_PHRASE.match(str(m.get("text") or "").strip())
        if hit and hit.group(1) == workload and m.get("user") and not m.get("bot_id") and not m.get("subtype") and not m.get("edited") \
                and ts_key(str(m.get("ts", ""))) > ts_key(confirm_ts):
            out.append(str(m["ts"]))
    return out


def _closed_reason(s: Settings, st: dict[str, Any], w: dict[str, Any]) -> str:
    """더 볼 필요가 없는 이유. 빈 문자열이면 계속 본다."""
    plan, th = obj(obj(st, "approval_executor"), "plan"), obj(st, "thread")
    if incident.same_request(st, w) or st.get("status") != "open":
        return "사건이 해소됐거나 다른 요청으로 바뀌었다"
    if obj(st, "report").get("status") != "bound" or th.get("status") != "posted" or not plan.get("confirm_ts") \
            or {th.get("channel"), w["channel"]} != {s.slack_channel} or {th.get("ts"), plan.get("thread_ts")} != {w["thread_ts"]}:
        return "등록이 끝난 정식 스레드가 아니다"
    if {plan.get("action_id"), obj(st, "pending_action").get("action_id")} != {w["action_id"]}:
        return "등록된 조치안이 바뀌었거나 이미 처리됐다"
    return ""


def retry_in(w: dict[str, Any] | None) -> float:
    """이 사건에서 L5 를 다시 부를 수 있을 때까지 남은 초. L5 가 바쁜 것이므로 새 승인에도 같이 적용한다."""
    at = [t for h in (w or {}).get("handled", {}).values() if (t := timeutil.parse(h.get("retry_at")))]
    return max(0.0, (max(at) - timeutil.now()).total_seconds()) if at else 0.0


def one(s: Settings, c: Any, paths: Paths, f: Path, source: str = "poll", events: dict[str, list[str]] | None = None) -> str:
    w = read_json(f)
    if w is None:
        return "gone"
    trail = Trail(paths.audit / f"{w['request_id']}.jsonl", {"incident_id": w["incident_id"], "request_id": w["request_id"]})
    handled: dict[str, Any] = w["handled"]

    def halt(why: str) -> str:
        w["halted"] = why
        write_json(f, w)
        (paths.state / "closed").mkdir(mode=0o700, exist_ok=True)
        f.replace(paths.state / "closed" / f.name)
        trail.write("script", "result", check="approval_watch", outcome="closed", reason=why)
        return "closed"

    if any(h["status"] == "sending" for h in handled.values()):
        return halt("이전 전달의 결과를 알 수 없다(다시 부르지 않는다)")
    created = timeutil.parse(str(w["created_at"]))
    if created is None or timeutil.now() - created > KEEP:
        return halt("감시 기간이 끝났다")
    try:
        st = incident.parse(c.store.get(w["state_key"]))  # 끊긴 동안에는 1분마다 읽으므로 조회 자체는 감사 기록에 남기지 않는다
    except Stop as e:
        return halt(str(e))
    why = _closed_reason(s, st, w)
    if why:
        return halt(why)
    confirm = str(st["approval_executor"]["plan"]["confirm_ts"])
    found = candidates(c.slack.thread(s.slack_channel, w["thread_ts"]), confirm, str(w["workload"]))
    todo = [ts for ts in found if handled.get(ts, {}).get("status") in (None, "waiting")]
    # 다시 전달하는 승인은 유효 시간까지만 보낸다. 처음 찾은 승인은 늦었더라도 한 번 보내 L5 가 스레드에 사유를 알리게 한다
    late = [ts for ts in todo if handled.get(ts, {}).get("tries") and timeutil.now().timestamp() - ts_key(ts)[0] > WINDOW]
    if late:
        for ts in late:
            handled[ts] = {**handled[ts], "status": "expired", "at": timeutil.iso(timeutil.now())}
        write_json(f, w)
        trail.write("script", "result", check="approval_retry", outcome="expired", approval_ts=late, reason="승인 유효 시간이 지나 다시 전달하지 않는다")
        todo = [ts for ts in todo if ts not in late]
    if not todo:
        return "waiting"
    ids = {ts: list(dict.fromkeys(handled.get(ts, {}).get("event_ids", []) + (events or {}).get(ts, []))) for ts in todo}
    for ts in todo:
        if ts not in handled:
            trail.write("script", "result", check="approval_found", outcome="found", approval_ts=ts, thread_ts=w["thread_ts"], action_id=w["action_id"], source=source, event_ids=ids[ts])
    if retry_in(w) > 0:  # 아직 부르지 않는다. 새 승인은 잃지 않도록 기록해 두고 다음 재시도 때 함께 전달한다
        new = {ts: {"status": "waiting", "tries": 0, "at": timeutil.iso(timeutil.now()), "source": source, "event_ids": ids[ts]} for ts in todo if ts not in handled}
        if new:
            handled.update(new)
            write_json(f, w)
        return "retry_wait"
    tries = {ts: int(handled.get(ts, {}).get("tries", 0)) + 1 for ts in todo}

    def mark(status: str, **kw: Any) -> None:  # L5 가 스레드 전체를 읽으므로 한 번의 호출이 todo 의 승인을 모두 처리한다
        for ts in todo:
            st1 = "gave_up" if status == "waiting" and tries[ts] >= MAX_TRIES else status
            handled[ts] = {"status": st1, "tries": tries[ts], "at": timeutil.iso(timeutil.now()), "source": source, "event_ids": ids[ts], **kw}
        write_json(f, w)

    mark("sending")
    payload = {"op": "execute", "channel": s.slack_channel, "thread_ts": w["thread_ts"]}
    try:
        r = trail.call("lambda", "execute", w["thread_ts"], "승인 전달", lambda: c.approver.invoke(payload), change=True,
                       note=lambda r: {**l5_note(r), "approval_ts": todo, "source": source, "event_ids": [i for ts in todo for i in ids[ts]]})
    except CallError as e:
        if e.outcome in ("throttled", "not_sent"):
            mark("waiting", retry_at=timeutil.iso(timeutil.now() + RETRY_GAP))
            return "retry_later" if any(handled[ts]["status"] == "waiting" for ts in todo) else "gave_up"
        mark(e.outcome)
        return halt("L5 호출 결과를 알 수 없다(다시 부르지 않는다)" if e.outcome == "unknown" else "L5 가 호출을 거부했다")
    mark("answered:" + r["result"][:20])
    return halt(f"L5 결과 {r['result'][:20]}") if r["result"] in FINAL else "answered"


def safe_one(s: Settings, c: Any, paths: Paths, f: Path, **kw: Any) -> str:
    """one 을 부르고 오류를 결과로 바꾼다. "실패" 로 시작하는 결과는 L5 를 부르지 않았다는 뜻이라 나중에 다시 봐도 된다."""
    try:
        return one(s, c, paths, f, **kw)
    except SlackError as e:
        code = str(e).rsplit(": ", 1)[-1]
        if code in _AUTH:
            raise ConfigError(f"Slack 봇 토큰 또는 권한 오류({code})") from None
        return "실패: 조회 " + mask.cut(str(e), 120)
    except Unavailable as e:
        return "실패: 조회 " + mask.cut(str(e), 120)
    except AuditError as e:
        return "실패: " + str(e)
    except OSError as e:
        return f"실패: 처리 기록 저장({type(e).__name__})"
    except (ValueError, KeyError, TypeError) as e:
        return f"감시 파일 오류({type(e).__name__})"
