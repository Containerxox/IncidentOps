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
DIAG_DIR = "/var/log/incidentops/ai"  # root 전용(700). 실패한 실행의 마스킹한 진단 기록
DIAG_KEEP = 20
LOG_MARK = "<<<IO-KIRO-LOG>>>"
# kiro-cli 가 끝난 뒤 같은 서비스 안에서 로그 끝부분을 stderr 로 내보낸다(PrivateTmp 라 서비스가 끝나면 로그가 사라진다).
# 실패했을 때만 내보낸다. 외부 값은 넣지 않는 고정 문자열이다 [추정: 로그 위치 $TMPDIR/kiro-log/kiro-chat.log, 실행 파일 문자열]
WRAP = ('"$@"; rc=$?; if [ "$rc" -ne 0 ]; then for f in "$TMPDIR/kiro-log/kiro-chat.log" /tmp/kiro-log/kiro-chat.log; do '
        'if [ -f "$f" ]; then echo >&2; echo "' + LOG_MARK + '" >&2; tail -c 32000 -- "$f" >&2; break; fi; done; fi; exit "$rc"')
# systemd 는 명령 인자의 "${이름}" 과 단독 "$이름" 을 환경 변수로 바꾸고, 지정자(%)를 쓸 수 있다. 그래서 WRAP 에는 "${" 와 "%" 를 쓰지 않는다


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


def sandbox(home: str, uid: int, gid: int) -> dict[str, str]:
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
        # ~/.kiro/sessions: kiro-cli 의 세션 저장 위치. 실행마다 새로 만드는 kiro 소유 tmpfs 라 대화가 다음 실행에 남지 않고,
        # 서비스가 끝나면 mount namespace 와 함께 사라진다(B3-0 1차: 홈을 덮은 뒤 ~/.kiro 가 root 소유라 만들지 못했다 [추정])
        "ProtectSystem": "strict", "TemporaryFileSystem": f"{home} {home}/.kiro/sessions:uid={uid},gid={gid},mode=0700,size=256m",
        "BindReadOnlyPaths": f"{home}/.local/bin {home}/.kiro/agents/{AGENT}.json {home}/.kiro/settings/cli.json",
        "BindPaths": f"{home}/.local/share/kiro-cli",  # 로그인 정보·대화 DB(kiro-cli 가 쓴다)
        "ReadWritePaths": HOOK_DIR, "InaccessiblePaths": "-/etc/incidentops -/var/lib/iokiro/done -/var/lib/iokiro/audit -/var/lib/iokiro/state",
        # 네트워크: 인스턴스 메타데이터(역할 자격 증명) 차단. iptables 규칙(incidentops-firewall)과 이중
        "RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX", "IPAddressDeny": "169.254.169.254/32 fd00:ec2::254/128",
        "WorkingDirectory": "/tmp",
    }


def ai_command(home: str, uid: int, gid: int) -> list[str]:
    """root 가 systemd-run 으로 kiro 사용자의 일회성 서비스를 만든다. sudo 는 쓰지 않는다. 외부 값은 넣지 않는다(입력은 표준 입력)."""
    env = {"HOME": home, "USER": AI_USER, "LANG": "C.UTF-8", "TMPDIR": "/tmp", "PATH": f"{home}/.local/bin:/usr/bin:/bin"}
    return [SYSTEMD_RUN, "--wait", "--pipe", "--collect", "--service-type=exec", f"--uid={AI_USER}", f"--gid={AI_USER}",
            *(f"--property={k}={v}" for k, v in sandbox(home, uid, gid).items()), *(f"--setenv={k}={v}" for k, v in env.items()),
            "/usr/bin/sh", "-c", WRAP, "io-ai",
            f"{home}/.local/bin/kiro-cli", "chat", "--no-interactive", "--agent", AGENT, "--trust-tools=", "--output-format", "stream-json"]


_RESULT = re.compile(r"Finished with result: ([a-z-]+)")
TOOL_STOP = "Tool approval required"


def systemd_result(err: str) -> str | None:
    """systemd-run 이 마지막에 쓰는 결과. 로그 끝부분 뒤에 나오므로 마지막 것을 쓴다(로그 안의 같은 문구에 속지 않는다)."""
    m = _RESULT.findall(err)
    return m[-1] if m else None


def status_of(rc: int, err: str, outcome: str = "finished") -> str:
    """실행 결과 분류. systemd 의 "Finished with result:" 줄, kiro-cli 의 멈춤 문구, stream-json 의 결과(stream.parse)를 본다.

    done 만 정상이다. init_failed = 세션을 만들기 전 실패(질문이 모델로 가지 않음), ai_error = 세션 뒤 실패,
    output_invalid = 출력을 해석할 수 없음, incomplete = 종료 이벤트가 없거나 답변이 잘림, failed = 그 밖의 실패.
    """
    res = systemd_result(err) or ""
    if TOOL_STOP in err.partition(LOG_MARK)[0]:  # kiro-cli 로그(신뢰하지 않는 글)에 같은 문구가 있어도 세지 않는다
        return "tool_approval"  # 승인이 필요한 도구를 만나 실행하지 않고 멈췄다
    if res == "timeout":
        return "timeout"
    if res == "oom-kill":
        return "memory"
    if outcome in ("init_failed", "ai_error"):
        return outcome
    if outcome == "unparsable":
        return "output_invalid"
    if rc != 0:
        return "failed"
    return "done" if outcome == "finished" else "incomplete"


_LOGLINE = re.compile(r"(?i)error|warn|fail|panic|denied|permission|no such file|read-only|not found|timed? ?out")
_LONG = re.compile(r"[A-Za-z0-9+/=_.~-]{40,}")  # 마스킹 규칙에 없는 긴 토큰류(세션 토큰 등)


def scrub(s: str, n: int) -> str:
    """진단 기록용: 비밀 마스킹(approver.mask) 뒤 긴 토큰류를 가리고 자른다."""
    from approver import mask

    return _LONG.sub("<long-token>", mask.text(s))[:n]


def diagnose(err: str, info: dict[str, Any]) -> dict[str, Any]:
    """실패 원인 확인용 기록. 원문을 남기지 않고 마스킹한 줄만 남긴다(로그는 오류·경고로 보이는 줄의 끝 40줄)."""
    head, _, log = err.partition(LOG_MARK)
    lines = [x for x in head.splitlines() if x.strip() and not x.startswith(("Running as unit", "Finished with", "Main processes",
                                                                                "Service runtime", "CPU time", "Memory peak"))]
    picked = [x for x in log.splitlines() if _LOGLINE.search(x)][-40:]
    e = info.get("error") or {}
    return {"stage": scrub(str(e.get("stage") or ""), 40), "message": scrub(str(e.get("message") or ""), 400),
            "stderr": [scrub(x, 300) for x in lines[-10:]], "log": [scrub(x, 300) for x in picked], "log_found": bool(log)}


def keep_diag(result: dict[str, Any]) -> str | None:
    """실패 기록을 root 전용 파일로 남긴다(최근 DIAG_KEEP 개). 실패해도 실행 결과에는 영향이 없다."""
    try:
        os.makedirs(DIAG_DIR, mode=0o700, exist_ok=True)
        os.chmod(DIAG_DIR, 0o700)
        name = f"{DIAG_DIR}/{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{result.get('input', {}).get('sha256', 'none')[:12]}.json"
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=1)
        for old in sorted(os.listdir(DIAG_DIR))[:-DIAG_KEEP]:
            os.unlink(f"{DIAG_DIR}/{old}")
        return name
    except OSError:
        return None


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
    p = pwd.getpwnam(AI_USER)
    try:
        r = subprocess.run(ai_command(p.pw_dir, p.pw_uid, p.pw_gid), input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=AI_SECONDS + 60,
                           env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, cwd="/", check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {**base, "status": "timeout" if isinstance(e, subprocess.TimeoutExpired) else "start_failed", "wall_s": round(time.monotonic() - t0, 1)}, ""
    from .stream import parse

    err = r.stderr.decode("utf-8", "replace")
    out = r.stdout[:MAX_OUTPUT].decode("utf-8", "replace")
    info = parse(out)
    res: dict[str, Any] = {**base, "exit_code": r.returncode, "status": status_of(r.returncode, err, info["outcome"]), "outcome": info["outcome"],
                           "wall_s": round(time.monotonic() - t0, 1), "systemd_result": systemd_result(err), "stdout_bytes": len(r.stdout),
                           "stderr_tail": scrub(err.partition(LOG_MARK)[0][-600:], 600)}
    if res["status"] != "done":
        res["diag"] = diagnose(err, info)
        res["diag_file"] = keep_diag(res)
    return res, out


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
