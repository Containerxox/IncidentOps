"""kiro-cli 도구 Hook(preToolUse·postToolUse). 이 Agent 에는 도구가 없으므로, 불리면 그 자체가 이상 신호다.

- preToolUse 는 기록한 뒤 **항상 종료 코드 2 로 막는다**(도구 목록 비우기·자동 승인 끄기 다음의 세 번째 방어).
  기록에 실패해도 막는다. kiro-cli 는 preToolUse 의 종료 코드 2 를 "도구 차단"으로 처리한다 [추정: 문서, B3-0 에서 확인].
- postToolUse 가 불렸다면 도구가 실제로 실행된 것이다. 기록만 하고(0) 감사 대조(audit.check)에서 문제로 남긴다.
- 파일 본문·도구 출력은 저장하지 않고 크기와 SHA-256 만 남긴다. 나머지는 쓰기 전에 마스킹한다.
- 이 파일은 LLM 과 같은 OS 사용자가 쓴다. 그래서 단독 증거가 아니다(DESIGN §5-5).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any

from approver import mask

CURRENT = "/var/lib/iokiro/current"
HOOK_DIR = "/var/lib/iokiro/hook"
_RID = re.compile(r"^rq-[0-9a-f]{16}$")
_BODY = {"content", "text", "file_text", "new_str", "old_str", "newStr", "oldStr", "diff", "command_output"}
MAX_ARG = 500


def digest(v: Any) -> dict[str, Any]:
    b = (v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True)).encode("utf-8", "replace")
    return {"bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()}


def clean(v: Any, key: str = "") -> Any:
    """인자를 저장용으로 바꾼다. 본문은 지문만, 나머지 문자열은 마스킹하고 자른다."""
    if key in _BODY:
        return digest(v)
    if isinstance(v, dict):
        return {mask.cut(str(k), 80): clean(e, str(k)) for k, e in v.items()}
    if isinstance(v, (list, tuple)):
        return [clean(e) for e in v[:20]]
    return mask.cut(v, MAX_ARG) if isinstance(v, str) else v


def run_ids(current: str) -> dict[str, Any]:
    try:
        with open(os.path.join(current, "run.json"), encoding="utf-8") as f:
            d = json.load(f)
        return {k: d.get(k) for k in ("incident_id", "request_id", "ssm_command_id")}
    except (OSError, ValueError, AttributeError):
        return {"incident_id": None, "request_id": None, "ssm_command_id": None}


def record(ev: dict[str, Any], ids: dict[str, Any]) -> dict[str, Any]:
    name = str(ev.get("hook_event_name") or "")
    phase = {"pretooluse": "attempt", "posttooluse": "result"}.get(name.lower(), "other")
    out: dict[str, Any] = {
        "at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        **ids, "actor": "llm", "phase": phase,
        "session_id": mask.cut(str(ev.get("session_id") or ev.get("session_key") or ""), 120),
        "tool": mask.cut(str(ev.get("tool_name") or ""), 120), "args": clean(ev.get("tool_input")),
    }
    if phase == "attempt":
        out["outcome"] = "blocked"  # main 이 종료 코드 2 로 막는다
    elif phase == "result":
        out["outcome"] = "ran"  # 막았는데도 결과가 왔다 = 도구가 실행됐다
        out["result"] = digest(ev.get("tool_response"))
    return out


def write(path: str, rec: dict[str, Any]) -> None:
    data = (json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    try:
        if os.write(fd, data) != len(data):
            raise OSError("부분 기록")
    finally:
        os.close(fd)


def main(stdin: Any = None, current: str = CURRENT, hook_dir: str = HOOK_DIR) -> int:
    phase = ""
    try:
        ev = json.loads((stdin or sys.stdin).read())
        phase = str(ev.get("hook_event_name") or "").lower()
        ids = run_ids(current)
        rid = str(ids.get("request_id") or "")
        name = rid if _RID.match(rid) else "unbound"
        write(os.path.join(hook_dir, name + ".jsonl"), record(ev, ids))
    except Exception as e:  # noqa: BLE001 - 원문을 남기지 않고 종류만 알린다
        print(f"감사 기록 실패({type(e).__name__})", file=sys.stderr)
    if phase == "posttooluse":
        return 0
    print("IncidentOps: 이 Agent 는 도구를 쓸 수 없다. 받은 자료만으로 JSON 답변을 작성한다.", file=sys.stderr)  # kiro-cli 가 AI 에게 돌려준다 [추정]
    return 2


if __name__ == "__main__":
    sys.exit(main())
