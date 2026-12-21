"""iokiro 사용자로 실행하는 명령: prepare | publish | archive | listen(상시 실행). 출력은 마스킹한 JSON 한 줄이다(SSM·journald 에 남는다)."""

from __future__ import annotations

import fcntl
import json
import os
import sys
from typing import Any

from approver import mask

from . import audit, settings
from .clients import CallError, Clients
from .incident import Stop
from .prepare import archive, prepare
from .publish import Publisher

SKIP = 10  # 이미 처리한 요청
MAX_INPUT = 20_000_000
CONFIG = 78  # 설정·인증 오류. systemd 가 다시 시작하지 않는다(RestartPreventExitStatus)


def emit(**kw: Any) -> None:
    print(json.dumps(kw, ensure_ascii=False), flush=True)


def listen(s: settings.Settings, paths: settings.Paths) -> int:
    import signal
    import threading

    from .listen import serve

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    with open(paths.state / "approvals.lock", "w", encoding="utf-8") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            emit(step="listen", result="stopped", reason="이미 실행 중이다")
            return 1
        serve(s, lambda: Clients(s), paths, emit, stop)
    emit(step="listen", result="stopped", reason="종료 신호")
    return 0


def main(argv: list[str]) -> int:
    os.umask(0o027)
    paths = settings.Paths()
    cmd = argv[1] if len(argv) == 2 else ""
    try:
        if cmd == "archive":
            archive(paths)
            return 0
        s = settings.load()
        c = Clients(s)
        if cmd == "prepare":
            run = prepare(s, c, paths, dict(os.environ))
            if run is None:
                emit(step="prepare", result="skipped", reason="이미 처리한 요청이다")
                return SKIP
            emit(step="prepare", result="ok", incident_id=run["incident_id"], request_id=run["request_id"])
            return 0
        if cmd == "publish":
            d = json.loads(sys.stdin.buffer.read(MAX_INPUT).decode("utf-8", "replace"))
            pub = Publisher(s, c, paths)
            try:
                out = pub.run(d["crew"], d["transcript"])
            finally:
                if hasattr(pub, "t") and pub.t.path.exists():
                    emit(step="audit", **audit.summary(pub.t.path))
            emit(step="publish", **out)
            return 0 if out["result"] in ("registered", "posted_only") else 4
        if cmd == "listen":
            return listen(s, paths)
        print("사용법: io-kiro prepare|publish|archive|listen", file=sys.stderr)
        return 2
    except settings.ConfigError as e:
        emit(step=cmd, result="config_error", reason=mask.cut(str(e), 300))
        return CONFIG
    except settings.SettingsError as e:
        emit(step=cmd, result="stopped", reason=mask.cut(str(e), 300))
        return CONFIG if cmd == "listen" else 1
    except (Stop, CallError, audit.AuditError) as e:
        emit(step=cmd, result="stopped", reason=mask.cut(str(e), 300))
    except Exception as e:  # noqa: BLE001 - 원문에 비밀이 섞일 수 있어 종류만 남긴다
        emit(step=cmd, result="error", reason=type(e).__name__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
