"""④ 승인 전달(1분 타이머): 등록이 끝난 사건의 정식 스레드에서 승인 문구를 찾으면 L5 execute 를 한 번 부른다.

Kiro 는 승인을 판정하지 않는다. 승인자, 유효 시간, 대상은 L5 가 직접 다시 검증한다.
중복 방지: 부르기 전에 승인 메시지 ts 를 파일에 sending 으로 남긴다. 다시 켜졌을 때 sending 이 남아 있으면 결과를 모르는 것이므로
다시 부르지 않고 멈춘다. 확실히 실행되지 않은 경우(429, 연결 실패)에만 다음 주기에 같은 승인을 다시 전달한다.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

from approver import mask, timeutil
from approver.rules import _EXACT_PHRASE
from approver.slack import SlackError, ts_key
from approver.state import obj
from approver.store import Unavailable

from . import incident
from .audit import AuditError, Trail
from .clients import CallError
from .incident import Stop
from .publish import l5_note
from .settings import Paths, Settings, read_json, write_json

FINAL = ("executed", "failed", "external", "uncertain", "previous")
MAX_TRIES = 30  # 429·연결 실패로 다시 전달하는 최대 횟수(승인 유효 시간 30분과 같다)
KEEP = timedelta(hours=24)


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


def one(s: Settings, c: Any, paths: Paths, f: Path, now: Any = timeutil.now) -> str:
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
    if created is None or now() - created > KEEP:
        return halt("감시 기간이 끝났다")
    try:
        st = incident.parse(c.store.get(w["state_key"]))  # 1분마다 읽으므로 조회 자체는 감사 기록에 남기지 않는다
    except Stop as e:
        return halt(str(e))
    why = _closed_reason(s, st, w)
    if why:
        return halt(why)
    confirm = str(st["approval_executor"]["plan"]["confirm_ts"])
    found = candidates(c.slack.thread(s.slack_channel, w["thread_ts"]), confirm, str(w["workload"]))
    todo = [ts for ts in found if handled.get(ts, {}).get("status") in (None, "waiting")]
    if not todo:
        return "waiting"
    for ts in todo:
        if ts not in handled:
            trail.write("script", "result", check="approval_found", outcome="found", approval_ts=ts, thread_ts=w["thread_ts"], action_id=w["action_id"])
    tries = max(int(handled.get(ts, {}).get("tries", 0)) for ts in todo) + 1

    def mark(status: str) -> None:  # L5 가 스레드 전체를 읽으므로 한 번의 호출이 todo 의 승인을 모두 처리한다
        for ts in todo:
            handled[ts] = {"status": status, "tries": tries, "at": timeutil.iso(now())}
        write_json(f, w)

    mark("sending")
    payload = {"op": "execute", "channel": s.slack_channel, "thread_ts": w["thread_ts"]}
    try:
        r = trail.call("lambda", "execute", w["thread_ts"], "승인 전달", lambda: c.approver.invoke(payload), change=True,
                       note=lambda r: {**l5_note(r), "approval_ts": todo})
    except CallError as e:
        if e.outcome in ("throttled", "not_sent"):
            mark("waiting" if tries < MAX_TRIES else "gave_up")
            return "retry_later"
        mark(e.outcome)
        return halt("L5 호출 결과를 알 수 없다(다시 부르지 않는다)" if e.outcome == "unknown" else "L5 가 호출을 거부했다")
    mark("answered:" + r["result"][:20])
    return halt(f"L5 결과 {r['result'][:20]}") if r["result"] in FINAL else "answered"


def cycle(s: Settings, c: Any, paths: Paths) -> dict[str, str]:
    out = {}
    for f in sorted((paths.state / "watch").glob("rq-*.json")):
        try:
            out[f.stem] = one(s, c, paths, f)
        except (Unavailable, SlackError) as e:
            out[f.stem] = "조회 실패: " + mask.cut(str(e), 120)  # 아무것도 부르지 않았다. 다음 주기에 다시 본다
        except AuditError as e:
            out[f.stem] = str(e)
        except (ValueError, KeyError, TypeError) as e:
            out[f.stem] = f"감시 파일 오류({type(e).__name__})"
    return out
