"""감사 기록: 요청(rq-…)마다 JSON Lines 파일 하나. 계획(planned)과 실제 실행(executed)을 나눠 적는다.

- 스크립트의 외부 호출은 모두 Trail.call 로 한다. 변경 호출은 보내기 전에 started 를 먼저 적으므로, 도중에 꺼져도 흔적이 남는다.
- AI 도구는 Hook 기록과 Crew 대화 기록을 대조해 옮긴다. 본문·응답 원문·대화 원문은 저장하지 않고 크기와 SHA-256 만 남긴다.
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

from .hook import DENIED, clean, digest

T = TypeVar("T")
CURRENT = "/var/lib/iokiro/current/"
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


# ---- AI 도구: Hook 기록과 대화 기록 대조 ----

def tools_in(transcript: str) -> tuple[list[dict[str, Any]], str]:
    """대화 기록에서 (도구 호출 목록, 마지막 답변)을 꺼낸다. 형식을 모르면 ValueError."""
    calls: dict[str, dict[str, Any]] = {}
    answer: list[str] = []
    for line in transcript.splitlines():
        if not line.strip():
            continue
        d = json.loads(line)
        role, meta = d.get("role"), d.get("meta") or {}
        if role == "assistant":
            answer.append(str(d.get("content") or ""))
        elif role == "tool":
            answer = []  # 마지막 도구 뒤의 글만 답변이다
            cid = str(meta.get("tool_call_id") or f"line-{len(calls)}")
            try:
                args = json.loads(meta.get("input") or "null")
            except ValueError:
                args = None
            title = str(d.get("content") or "")
            c = calls.setdefault(cid, {"tool": title.partition(":")[2].strip() or title, "args": args, "denied": False, "done": False})
            c["denied"] |= title.startswith("Refused:") or bool(DENIED.search(str(meta.get("output") or "")[:400]))
            c["done"] |= bool(meta.get("done"))
    return list(calls.values()), "\n".join(a for a in answer if a.strip())


def _path(args: Any) -> str:
    return str(args.get("path") or "") if isinstance(args, dict) else ""


def reconcile(trail: Trail, hook_file: Path, transcript: str) -> tuple[list[str], set[str], str]:
    """AI 도구 기록을 감사 기록으로 옮기고 (문제, 읽은 파일, 답변)을 돌려준다. 문제가 있으면 조치안을 만들지 않는다."""
    problems: list[str] = []
    try:
        calls, answer = tools_in(transcript)
    except (ValueError, AttributeError):
        trail.write("script", "result", check="tool_records", outcome="incomplete")
        return ["AI 도구 기록을 해석할 수 없다"], set(), ""
    hooks: list[dict[str, Any]] = []
    try:
        hooks = [json.loads(x) for x in hook_file.read_text(encoding="utf-8").splitlines() if x.strip()]
    except (OSError, ValueError):
        problems.append("Hook 기록을 읽을 수 없다")
    rid = trail.ids.get("request_id")
    if any(h.get("request_id") != rid for h in hooks):
        problems.append("Hook 기록에 다른 요청의 기록이 있다")
    if len({h.get("session_id") for h in hooks}) > 1:
        problems.append("Hook 기록에 다른 Crew 세션이 섞여 있다")
    ran = [c for c in calls if not c["denied"]]
    denied = [c for c in calls if c["denied"]]
    attempts = Counter(_path(h.get("args")) for h in hooks if h.get("phase") == "attempt")
    results = Counter(h.get("outcome") for h in hooks if h.get("phase") == "result")
    if attempts != Counter(mask.cut(_path(c["args"]), 500) for c in ran) or results["denied"] != len(denied) or results["returned"] != len(ran):
        problems.append("Hook 기록과 Crew 대화 기록의 도구 사용이 다르다")
    for c in calls:
        trail.write("llm", "denied" if c["denied"] else "executed", tool=c["tool"], args=clean(c["args"]), completed=c["done"],
                    source="hook+transcript" if not problems else "transcript")
    if not ran:
        problems.append("AI 가 자료를 읽은 기록이 없다")
    if denied:
        problems.append(f"AI 가 허용되지 않은 접근을 {len(denied)}번 시도했다(모두 거부됨)")
    if any(c["tool"] != "Read File" for c in calls):
        problems.append("AI 가 파일 읽기가 아닌 도구를 썼다")
    if any(not c["done"] for c in ran):
        problems.append("끝나지 않은 도구 기록이 있다")
    read = {p[len(CURRENT):] for c in ran if (p := _path(c["args"])).startswith(CURRENT)}
    trail.write("llm", "answer", content=digest(answer))  # AI 의 답변은 글일 뿐 실행이 아니다
    trail.write("script", "result", check="tool_records", outcome="incomplete" if problems else "complete", problems=problems)
    return problems, read, answer


def summary(path: Path) -> dict[str, Any]:
    """EC2 밖(SSM 출력)에 남길 요약. 파일 앞부분의 크기와 SHA-256 으로 나중에 바뀌었는지 확인한다."""
    data = path.read_bytes()
    recs = [json.loads(x) for x in data.decode("utf-8").splitlines()]
    n = Counter(f"{r['actor']}:{r['phase']}:{r.get('system') or r.get('tool') or r.get('check') or '-'}:{r.get('operation', '-')}:{r.get('outcome', '-')}" for r in recs)
    return {"audit_bytes": len(data), "audit_sha256": hashlib.sha256(data).hexdigest(), "records": len(recs), "counts": dict(sorted(n.items()))}
