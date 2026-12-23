"""kiro-cli `--output-format stream-json` 출력 해석. 표준 라이브러리만 쓴다(root 인 launch 와 iokiro 인 audit 가 함께 쓴다).

[확인: B3-0 1차 실제 출력, kiro-cli 2.37.1]
- 한 줄에 JSON 하나이고 모양은 `{"type": <종류>, "data": {…}}` 이다.
  - runStarted: data = {payloadSchema: "acp", acpProtocolVersion, engine}
  - runError: data = {sessionId, stage, message}. 세션을 만들기 전 실패는 stage "init", sessionId null 이었다.
[추정: 실행 파일의 문자열(runFinished, finalText, finalTextTruncated, sessionUpdate). 실제 모양은 B3-0 재실행에서 확인]
  - sessionUpdate: data = ACP 세션 알림({sessionId, update: {sessionUpdate: …}}) 또는 그 update 자체
  - runFinished: data = {finalText, finalTextTruncated, …}
- 이 모양이 아닌 줄은 해석 실패(bad)로 센다. 모르는 종류는 따로 센다(unknown). 둘 다 조치안을 만들지 않는 사유다.
- 도구·권한처럼 보이는 것은 어느 줄에 있든 도구 시도로 센다(넓게 잡는다).
"""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

TOP = ("runStarted", "sessionUpdate", "runFinished", "runError")
# 도구가 없는 Agent 에서 나와도 되는 세션 갱신(ACP). 이 밖의 종류는 unknown 이다
QUIET = ("agent_message_chunk", "agent_thought_chunk", "user_message_chunk", "plan", "available_commands_update",
         "current_mode_update", "session_info_update", "usage_update", "config_option_update")
_TOOLISH = re.compile(r"tool|permission", re.I)
# 결과(outcome): finished 만 정상이다
OUTCOMES = ("finished", "init_failed", "ai_error", "unparsable", "incomplete", "truncated")


def _has_key(v: Any, key: str, depth: int = 0) -> bool:
    if depth > 6:
        return False
    if isinstance(v, dict):
        return key in v or any(_has_key(e, key, depth + 1) for e in v.values())
    return any(_has_key(e, key, depth + 1) for e in v) if isinstance(v, list) else False


def _toolish(v: Any, depth: int = 0) -> bool:
    """키 이름이나 종류 이름에 tool·permission 이 들어 있는가(값 안의 일반 글은 보지 않는다).
    키는 값이 비어 있지 않을 때만 센다(예: 집계 항목 "toolCalls": 0 은 도구 시도가 아니다)."""
    if depth > 6:
        return False
    if isinstance(v, dict):
        for k, e in v.items():
            if (_TOOLISH.search(str(k)) and e not in (None, 0, False, "", [], {})) or \
                    (k in ("type", "method", "sessionUpdate", "kind") and isinstance(e, str) and _TOOLISH.search(e)):
                return True
            if _toolish(e, depth + 1):
                return True
        return False
    return any(_toolish(e, depth + 1) for e in v) if isinstance(v, list) else False


def _text(c: Any) -> str:
    if isinstance(c, dict) and c.get("type", "text") == "text":
        return str(c.get("text") or "")
    return c if isinstance(c, str) else ""


def parse(stream: str) -> dict[str, Any]:
    kinds: Counter[str] = Counter()
    unknown: Counter[str] = Counter()
    tools: dict[str, dict[str, Any]] = {}
    chunks: list[str] = []
    bad = 0
    started = finished = truncated = False
    final: str | None = None
    error: dict[str, Any] | None = None

    def tool(tid: Any, kind: str, u: dict[str, Any]) -> None:
        t = tools.setdefault(str(tid or f"n{len(tools)}")[:80], {"kind": kind, "title": "", "status": ""})
        t["title"] = str(u.get("title") or u.get("name") or t["title"])[:120]
        t["status"] = str(u.get("status") or t["status"])[:30]

    for line in stream.splitlines():
        if not line.strip():
            continue
        try:
            d = json.loads(line)
        except ValueError:
            bad += 1
            continue
        ok = isinstance(d, dict) and isinstance(d.get("type"), str) and isinstance(d.get("data"), dict)
        if not ok:
            bad += 1
            if isinstance(d, (dict, list)) and (_toolish(d) or _has_key(d, "toolCallId")):
                tool(None, "?", d if isinstance(d, dict) else {})
            continue
        typ, data = d["type"][:60], d["data"]
        if typ not in TOP:
            unknown[typ] += 1
            kinds[typ] += 1
            if _toolish(d) or _has_key(d, "toolCallId"):
                tool(None, typ, data)
            continue
        if typ == "sessionUpdate":
            u = data.get("update") if isinstance(data.get("update"), dict) else data
            kind = str(u.get("sessionUpdate") or "?")[:60]
            kinds[kind] += 1
            if _TOOLISH.search(kind) or _has_key(u, "toolCallId") or _toolish(u):
                tool(u.get("toolCallId"), kind, u)
            elif kind == "agent_message_chunk":
                chunks.append(_text(u.get("content")))
            elif kind not in QUIET:
                unknown[kind] += 1
            continue
        kinds[typ] += 1
        if _toolish(data) or _has_key(data, "toolCallId"):
            tool(None, typ, data)
        if typ == "runStarted":
            started = True
        elif typ == "runFinished":
            finished = True
            truncated = data.get("finalTextTruncated") is True
            if isinstance(data.get("finalText"), str):
                final = data["finalText"]
        else:  # runError
            error = {"stage": str(data.get("stage") or "")[:40], "session": data.get("sessionId") is not None,
                     "message": str(data.get("message") or "")[:400]}

    if error:
        outcome = "init_failed" if error["stage"] == "init" or not error["session"] else "ai_error"
    elif bad or not kinds:
        outcome = "unparsable"
    elif not (started and finished) or final is None:
        outcome = "incomplete"  # 시작·종료 이벤트와 최종 답변(finalText)이 모두 있어야 정상이다
    elif truncated:
        outcome = "truncated"
    else:
        outcome = "finished"
    chunk_text = "".join(chunks)
    # 답변은 runFinished 의 finalText(kiro-cli 가 정한 최종 답변)를 쓴다. 없으면 조각을 이어 붙인다(이때는 결과가 finished 가 아니다)
    answer = final if final is not None else chunk_text
    return {"answer": answer, "answer_source": "finalText" if final is not None else "chunks", "chunks_match": final is None or final == chunk_text,
            "kinds": dict(kinds), "unknown": dict(unknown), "tools": list(tools.values()), "bad": bad, "outcome": outcome, "error": error}
