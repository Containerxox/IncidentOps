"""SSM 이 root 로 부르는 시작점. 단계마다 필요한 사용자로 바꿔 실행한다.

  준비·게시 = iokiro(인스턴스 역할로 AWS·Slack·GitHub 접근), 작성 = kiro(kiro-cli, 도구 없음, 인스턴스 역할 접근 차단).
AI 는 systemd-run 의 일회성 서비스로 실행한다(메모리·프로세스·시간 상한, 파일 격리). 상시 실행하는 AI 프로세스는 없다.
두 사용자 사이의 자료는 root 가 파일로 쓰지 않고 표준 입력으로만 넘긴다. 외부 값은 명령에 넣지 않는다.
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
HOOK_DIR = "/var/lib/iokiro/hook"
AGENT = "incidentops-remediator"
INPUT = "input.md"  # prepare 가 만든 입력 문서(지침 밖의 자료 전부). 표준 입력으로만 넘긴다
AI_SECONDS = 720
MAX_INPUT = 400_000  # 바이트. prepare 의 상한(prepare.MAX_INPUT)과 같다
MAX_OUTPUT = 2_000_000
LOCK_WAIT = 1200
_PARAMS = ("IncidentId", "StateKey", "RequestId", "TaskId", "SummaryKey")
SYSTEMD_RUN = "/usr/bin/systemd-run"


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
    """AI 의 Agent 설정(지침 포함)과 kiro-cli 설정이 설치본(root 소유)과 같은가. 다르면 AI 를 실행하지 않는다.
    (Runbook 은 /opt/incidentops/runbooks 에 root 소유로만 있고 iokiro 가 읽어 입력에 넣는다)"""
    import pwd

    home = pwd.getpwnam(AI_USER).pw_dir
    for src, dst in ((f"{AGENT}.json", f".kiro/agents/{AGENT}.json"), ("cli.json", ".kiro/settings/cli.json")):
        with open(f"/opt/incidentops/agent/{src}", "rb") as f:
            want = f.read()
        got = run(AI_USER, ["/usr/bin/head", "-c", "1000000", "--", f"{home}/{dst}"], timeout=30, capture=True)
        if got.returncode != 0 or got.stdout != want:
            return False
    return True


def sandbox(home: str) -> dict[str, str]:
    """AI 실행 1회에 거는 systemd 속성. 커널(cgroup·mount namespace)이 강제한다. 값은 B3 의 실제 사용량으로 조정한다 [가정]."""
    return {
        # 자원 상한: 넘으면 커널이 끝낸다
        "MemoryMax": "3G", "MemorySwapMax": "0", "TasksMax": "256", "RuntimeMaxSec": str(AI_SECONDS), "KillMode": "control-group", "TimeoutStopSec": "10",
        # 권한: kiro 사용자 그대로, 권한 상승 수단 없음(sudo·setuid·capability)
        "NoNewPrivileges": "yes", "CapabilityBoundingSet": "", "AmbientCapabilities": "", "RestrictSUIDSGID": "yes", "LockPersonality": "yes",
        "RestrictNamespaces": "yes", "RestrictRealtime": "yes", "SystemCallArchitectures": "native", "UMask": "0077",
        "ProtectKernelTunables": "yes", "ProtectKernelModules": "yes", "ProtectKernelLogs": "yes", "ProtectControlGroups": "yes", "ProtectClock": "yes",
        "ProtectHostname": "yes", "PrivateDevices": "yes", "PrivateTmp": "yes",
        # 파일: 전체 읽기 전용. 홈은 빈 임시 폴더로 덮고 kiro-cli 에 필요한 것만 보이게 한다(Crew 자료·설정·mcp.json 은 보이지 않는다)
        "ProtectSystem": "strict", "TemporaryFileSystem": home,
        "BindReadOnlyPaths": f"{home}/.local/bin {home}/.kiro/agents/{AGENT}.json {home}/.kiro/settings/cli.json",
        "BindPaths": f"{home}/.local/share/kiro-cli",  # 로그인 정보·대화 DB(kiro-cli 가 쓴다)
        "ReadWritePaths": HOOK_DIR, "InaccessiblePaths": "-/etc/incidentops -/var/lib/iokiro/done -/var/lib/iokiro/audit -/var/lib/iokiro/state",
        # 네트워크: 인스턴스 메타데이터(역할 자격 증명) 차단. iptables 규칙(incidentops-firewall)과 이중
        "RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX", "IPAddressDeny": "169.254.169.254/32 fd00:ec2::254/128",
        "WorkingDirectory": "/tmp",
    }


def ai_command(home: str) -> list[str]:
    """root 가 systemd-run 으로 kiro 사용자의 일회성 서비스를 만든다. sudo 는 쓰지 않는다. 외부 값은 넣지 않는다(입력은 표준 입력)."""
    env = {"HOME": home, "USER": AI_USER, "LANG": "C.UTF-8", "TMPDIR": "/tmp", "PATH": f"{home}/.local/bin:/usr/bin:/bin"}
    return [SYSTEMD_RUN, "--wait", "--pipe", "--collect", "--service-type=exec", f"--uid={AI_USER}", f"--gid={AI_USER}",
            *(f"--property={k}={v}" for k, v in sandbox(home).items()), *(f"--setenv={k}={v}" for k, v in env.items()),
            f"{home}/.local/bin/kiro-cli", "chat", "--no-interactive", "--agent", AGENT, "--trust-tools=", "--output-format", "stream-json"]


_RESULT = re.compile(r"Finished with result: ([a-z-]+)")
TOOL_STOP = "Tool approval required"


def status_of(rc: int, err: str) -> str:
    """실행 결과 분류. systemd 의 "Finished with result:" 줄과 kiro-cli 의 멈춤 문구를 본다 [추정: B2.5 에서 확인]."""
    m = _RESULT.search(err)
    res = m.group(1) if m else ""
    if TOOL_STOP in err:
        return "tool_approval"  # 승인이 필요한 도구를 만나 실행하지 않고 멈췄다
    if res == "timeout":
        return "timeout"
    if res == "oom-kill":
        return "memory"
    return "done" if rc == 0 else "failed"


def read_input() -> bytes | None:
    """입력 문서를 iokiro 권한으로 읽는다(iokiro 가 만든 경로를 root 가 직접 열지 않는다). 상한을 넘으면 None."""
    r = run(SCRIPT_USER, ["/usr/bin/head", "-c", str(MAX_INPUT + 1), "--", f"{CURRENT}/{INPUT}"], timeout=30, capture=True)
    return r.stdout if r.returncode == 0 and 0 < len(r.stdout) <= MAX_INPUT else None


def ai(data: bytes | None) -> tuple[dict[str, Any], str]:
    """kiro-cli 를 한 번 실행하고 (결과, stream-json 출력)을 돌려준다. 다시 실행하지 않는다(사용량 중복 방지).
    실패해도 결과로 돌려줘 감사 기록에 남게 한다."""
    import hashlib
    import pwd

    base: dict[str, Any] = {"agent": AGENT, "exit_code": None}
    if data is None:
        return {**base, "status": "input_invalid"}, ""
    base["input"] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    if not agent_intact():
        return {**base, "status": "agent_changed"}, ""
    t0 = time.monotonic()
    try:
        r = subprocess.run(ai_command(pwd.getpwnam(AI_USER).pw_dir), input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=AI_SECONDS + 60,
                           env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, cwd="/", check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {**base, "status": "timeout" if isinstance(e, subprocess.TimeoutExpired) else "start_failed", "wall_s": round(time.monotonic() - t0, 1)}, ""
    err = r.stderr.decode("utf-8", "replace")
    m = _RESULT.search(err)
    return {**base, "exit_code": r.returncode, "status": status_of(r.returncode, err), "wall_s": round(time.monotonic() - t0, 1),
            "systemd_result": m.group(1) if m else None, "stdout_bytes": len(r.stdout), "stderr_tail": err[-600:]}, \
        r.stdout[:MAX_OUTPUT].decode("utf-8", "replace")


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
            result, stream = ai(read_input())
            data = json.dumps({"ai": result, "stream": stream}).encode("utf-8")
            return run(SCRIPT_USER, [APP, "publish"], data=data, timeout=900).returncode
        finally:
            run(SCRIPT_USER, [APP, "archive"], timeout=60)


if __name__ == "__main__":
    sys.exit(main())
