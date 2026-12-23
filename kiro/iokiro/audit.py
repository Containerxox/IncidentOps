"""감사 기록: 요청(rq-…)마다 JSON Lines 파일 하나. 계획(planned)과 실제 실행(executed)을 나눠 적는다.

- 스크립트의 외부 호출은 모두 Trail.call 로 한다. 변경 호출은 보내기 전에 started 를 먼저 적으므로, 도중에 꺼져도 흔적이 남는다.
- AI 출력(kiro-cli stream-json)과 Hook 기록을 옮긴다. 답변·출력 원문은 저장하지 않고 크기와 SHA-256 만 남긴다.
- 저장 전에 마스킹한다. 이 파일은 Kiro 호스트가 만든 기록이라 단독 증거가 아니다(DESIGN §5-5).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any, Callable, TypeVar

from approver import http, mask, timeutil

from . import stream as stream_mod
from .hook import digest

T = TypeVar("T")
# 형식을 확인한 식별자는 마스킹하지 않는다(UUID·해시의 숫자 12자리가 계정 ID 로 가려지면 대조할 수 없다)
_ID = re.compile(r"^(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9]{10}\.[0-9]{6}|INC-[0-9]{3,12}|rq-[0-9a-f]{16})$")


def _safe(v: Any) -> Any:
    if isinstance(v, str):
        return v if _ID.match(v) else mask.cut(v, 400)
    if isinstance(v, dict):
        return {str(k)[:60]: _safe(e) for k, e in v.items()}
    if isinstance(v, (list, tuple)):
        return [_safe(e) for e in v[:50]]
    return v


class AuditError(Exception):
    """기록하지 못했다. 기록 없이 외부 변경을 하지 않는다."""


class Trail:
    def __init__(self, path: Path, ids: dict[str, Any]) -> None:
        self.path = path
        self.ids = ids

    def write(self, actor: str, phase: str, **kw: Any) -> None:
        rec = {"at": timeutil.iso(timeutil.now()), **self.ids, "actor": actor, "phase": phase, **{k: _safe(v) for k, v in kw.items()}}
        data = (json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                if os.write(fd, data) != len(data):
                    raise OSError("부분 기록")
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as e:
            raise AuditError(f"감사 기록 실패({type(e).__name__})") from None

    def call(self, system: str, operation: str, target: str, purpose: str, fn: Callable[[], T], *, change: bool = False,
             note: Callable[[T], dict[str, Any]] | None = None) -> T:
        """외부 호출 하나를 실행하고 기록한다. 재시도하지 않는다."""
        base = {"system": system, "operation": operation, "target": target, "purpose": purpose, "change": change}
        if change:
            self.write("script", "started", **base)
        t0 = time.monotonic()
        try:
            r = fn()
        except Exception as e:
            sent = isinstance(e, http.NotSent)
            outcome = "not_sent" if sent else "unknown" if change else "failure"
            self.write("script", "executed", **base, outcome=getattr(e, "outcome", outcome), error=mask.cut(mask.err(e), 200),
                       ms=int((time.monotonic() - t0) * 1000))
            raise
        self.write("script", "executed", **base, outcome="success", ms=int((time.monotonic() - t0) * 1000), **(note(r) if note else {}))
        return r


# ---- AI 출력: kiro-cli stream-json 과 Hook 기록 ----
# 이 Agent 에는 도구가 하나도 없다(결정 2). 그래서 도구 이벤트나 Hook 기록이 하나라도 있으면 문제로 본다.
events = stream_mod.parse  # 해석 규칙은 stream.py(launch 와 같은 규칙)


def check(trail: Trail, hook_file: Path, stream: str) -> tuple[list[str], str]:
    """AI 출력을 감사 기록으로 옮기고 (문제, 답변)을 돌려준다. 문제가 있으면 조치안을 만들지 않는다(보고만)."""
    problems: list[str] = []
    ev = events(stream)
    trail.write("llm", "output", events=ev["kinds"], unknown=ev["unknown"], bad_lines=ev["bad"], outcome=ev["outcome"],
                answer_source=ev["answer_source"], chunks_match=ev["chunks_match"], usage=ev["usage"], stream=digest(stream))
    if ev["outcome"] != "finished":
        problems.append(f"AI 출력이 정상 종료 형식이 아니다({ev['outcome']})")
    if ev["bad"]:
        problems.append(f"AI 출력에 해석할 수 없는 줄이 있다({ev['bad']}줄)")
    if not ev["chunks_match"]:
        problems.append("AI 의 최종 답변(finalText)이 답변 조각과 다르다")
    if ev["unknown"]:
        problems.append(f"AI 출력에 모르는 이벤트가 있다({', '.join(sorted(ev['unknown'])[:5])})")
    hooks: list[dict[str, Any]] = []
    try:
        hooks = [json.loads(x) for x in hook_file.read_text(encoding="utf-8").splitlines() if x.strip()]
    except FileNotFoundError:
        pass  # 도구를 쓰지 않으면 Hook 이 불리지 않아 파일이 없다(정상)
    except (OSError, ValueError):
        problems.append("Hook 기록을 읽을 수 없다")
    for t in ev["tools"]:
        trail.write("llm", "tool_attempt", tool=t["title"] or t["kind"], status=t["status"], source="stream")
    for h in hooks:
        trail.write("llm", "tool_attempt", tool=h.get("tool"), args=h.get("args"), outcome=h.get("outcome"), source="hook")
    if ev["tools"] or hooks:
        problems.append(f"AI 가 도구를 쓰려고 했다(출력 {len(ev['tools'])}건, Hook {len(hooks)}건). 이 Agent 에는 도구가 없어야 한다")
    answer = ev["answer"]
    trail.write("llm", "answer", content=digest(answer))  # AI 의 답변은 글일 뿐 실행이 아니다
    trail.write("script", "result", check="ai_output", outcome="incomplete" if problems else "complete", problems=problems)
    return problems, answer


def summary(path: Path) -> dict[str, Any]:
    """EC2 밖(SSM 출력)에 남길 요약. 파일 앞부분의 크기와 SHA-256 으로 나중에 바뀌었는지 확인한다."""
    data = path.read_bytes()
    recs = [json.loads(x) for x in data.decode("utf-8").splitlines()]
    n = Counter(f"{r['actor']}:{r['phase']}:{r.get('system') or r.get('tool') or r.get('check') or '-'}:{r.get('operation', '-')}:{r.get('outcome', '-')}" for r in recs)
    return {"audit_bytes": len(data), "audit_sha256": hashlib.sha256(data).hexdigest(), "records": len(recs), "counts": dict(sorted(n.items()))}
