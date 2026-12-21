"""SSM 이 root 로 부르는 시작점. 단계마다 필요한 사용자로 바꿔 실행한다.

  준비·게시 = iokiro(인스턴스 역할로 AWS·Slack·GitHub 접근), 작성 = kiro(현재 사건 폴더 읽기만, 인스턴스 역할 접근 차단).
두 사용자의 결과는 root 가 파일로 쓰지 않고 표준 입력으로만 넘긴다. 외부 값은 명령에 넣지 않는다(AI 에게 주는 문장은 고정).
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import subprocess
import sys
import time
from typing import Any

APP = "/opt/incidentops/bin/io-kiro"
LOCK = "/run/incidentops.lock"
AI_USER = "kiro"
SCRIPT_USER = "iokiro"
CURRENT = "/var/lib/iokiro/current"
AGENT = "incidentops-reporter"
MESSAGE = "이번 사건의 보고서 초안을 작성해라."
AI_SECONDS = 720
MAX_CREDITS = "2"
LOCK_WAIT = 1200
_PARAMS = ("IncidentId", "StateKey", "RequestId", "TaskId", "SummaryKey")


def run(user: str, cmd: list[str], *, env: dict[str, str] | None = None, data: bytes | None = None, timeout: int,
        capture: bool = False) -> subprocess.CompletedProcess[bytes]:
    import grp
    import pwd

    p = pwd.getpwnam(user)
    clean = {"PATH": f"{p.pw_dir}/.local/bin:/usr/local/bin:/usr/bin:/bin", "HOME": p.pw_dir, "USER": user, "LANG": "C.UTF-8", **(env or {})}
    groups = [g.gr_gid for g in grp.getgrall() if user in g.gr_mem]
    return subprocess.run(cmd, env=clean, input=data, stdin=subprocess.DEVNULL if data is None else None, timeout=timeout, cwd="/", umask=0o027,
                          user=p.pw_uid, group=p.pw_gid, extra_groups=groups, stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.DEVNULL if capture else None, check=False)


def agent_intact() -> bool:
    """AI 의 권한 설정과 지침(파일 하나)이 설치본(root 소유)과 같은가. 다르면 AI 를 실행하지 않는다."""
    import pwd

    home = pwd.getpwnam(AI_USER).pw_dir
    with open(f"/opt/incidentops/agent/{AGENT}.json", "rb") as f:
        want = f.read()
    got = run(AI_USER, ["/usr/bin/head", "-c", "1000000", "--", f"{home}/.kiro/agents/{AGENT}.json"], timeout=30, capture=True)
    return got.returncode == 0 and got.stdout == want


def crew() -> tuple[dict[str, Any], str]:
    """Crew 를 한 번 실행하고 (결과 JSON, 대화 기록)을 돌려준다. 실패해도 결과로 돌려줘 감사 기록에 남게 한다."""
    out, transcript = _crew_once()
    if out.get("started") is False and out.get("exit_code") not in (0, None):
        # 앞 세션이 막 끝났을 때 Kiro CLI 의 DB 잠금으로 시작하지 못하는 일이 있다 [확인: 0.16.1]. AI 가 시작하지 않았을 때만 한 번 더 한다
        time.sleep(20)
        out, transcript = _crew_once()
    return out, transcript


def _crew_once() -> tuple[dict[str, Any], str]:
    if not agent_intact():
        return {"exit_code": None, "status": "Agent 설정이 설치본과 다르다"}, ""
    try:
        r = run(AI_USER, ["kirocrew", "chat", "--headless", "--agent", AGENT, "--cwd", CURRENT, "--timeout", str(AI_SECONDS),
                          "--budget", MAX_CREDITS, "--json", "-m", MESSAGE], timeout=AI_SECONDS + 60, capture=True)
        out = json.loads(r.stdout.decode("utf-8", "replace"))
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        return {"exit_code": None, "status": f"실행 실패({type(e).__name__})"}, ""
    if not isinstance(out, dict):
        return {"exit_code": r.returncode, "status": "결과 형식 오류"}, ""
    out["exit_code"] = r.returncode  # 프로그램이 말한 값이 아니라 실제 종료 코드를 쓴다
    import pwd

    path = str(out.get("transcript") or "")
    root = re.escape(pwd.getpwnam(AI_USER).pw_dir + "/.kiro/crew/sessions/")
    if not re.fullmatch(root + r"[A-Za-z0-9_-]+\.jsonl", path):
        return out, ""
    # 경로는 AI 사용자가 만든 값이다. root 가 아니라 그 사용자 권한으로 읽는다
    t = run(AI_USER, ["/usr/bin/head", "-c", "15000000", "--", path], timeout=30, capture=True)
    return out, t.stdout.decode("utf-8", "replace")


def main() -> int:
    env = {"SSM_" + k: os.environ.get("SSM_" + k, "") for k in _PARAMS}
    with open(LOCK, "w", encoding="utf-8") as f:
        end = time.monotonic() + LOCK_WAIT
        while True:  # 한 번에 한 사건만: current 폴더에는 항상 사건 하나만 있다
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > end:
                    print(json.dumps({"step": "lock", "result": "stopped", "reason": "앞선 사건이 끝나지 않았다"}, ensure_ascii=False))
                    return 1
                time.sleep(5)
        rc = run(SCRIPT_USER, [APP, "prepare"], env=env, timeout=180).returncode
        if rc == 10:
            return 0
        if rc:
            return rc
        try:
            result, transcript = crew()
            data = json.dumps({"crew": result, "transcript": transcript}).encode("utf-8")
            return run(SCRIPT_USER, [APP, "publish"], data=data, timeout=900).returncode
        finally:
            run(SCRIPT_USER, [APP, "archive"], timeout=60)


if __name__ == "__main__":
    sys.exit(main())
