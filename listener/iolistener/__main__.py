"""실행: python -m iolistener. 설정은 환경변수, 비밀값은 Secrets Manager 에서 메모리로만 읽는다.

권한(EKS Pod Identity): 상태 읽기(state/open/*), 처리 기록(actions/listener/*), 수신기용 Slack 비밀 읽기, L5 호출. 그 밖에는 없다.
"""

from __future__ import annotations

import json
import os
import re
import signal
import sys
import threading
from typing import Any, Callable

from approver import mask, slack

from .dispatch import CallError, Dispatcher
from .link import ConfigError, SocketLink
from .listen import Listener

_RULES = {
    "IO_BUCKET": re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"),
    "IO_SLACK_CHANNEL": re.compile(r"^[CG][A-Z0-9]{4,19}$"),
    "IO_LISTENER_SLACK_SECRET": re.compile(r"^[A-Za-z0-9_./:+=@-]{1,512}$"),
    "IO_APPROVER_FUNCTION": re.compile(r"^[A-Za-z0-9_-]{1,64}$"),
    "AWS_REGION": re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]$"),
}


def settings(env: Any) -> dict[str, str]:
    out = {k: str(env.get(k, "")).strip() for k in _RULES}
    bad = [k for k, v in out.items() if not _RULES[k].fullmatch(v)]
    if bad:
        raise ConfigError("설정이 없거나 형식이 올바르지 않다: " + ", ".join(bad))
    return out


def slack_tokens(sm: Any, secret_id: str) -> tuple[str, str]:
    """(봇 토큰, App-level 토큰). 형식: {"token":"xoxb-…","app_token":"xapp-…"}. 오류에 값을 넣지 않는다."""
    try:
        d = json.loads(sm.get_secret_value(SecretId=secret_id).get("SecretString") or "")
    except ValueError:
        d = None
    out = []
    for k, prefix in (("token", "xoxb-"), ("app_token", "xapp-")):
        v = d.get(k) if isinstance(d, dict) else None
        if not isinstance(v, str) or not v.strip().startswith(prefix):
            raise ConfigError(f"수신기 Slack 비밀에 {k} 가 없거나 형식이 다르다")
        out.append(v.strip())
    return out[0], out[1]


def approver_call(client: Any, function: str) -> Callable[[dict[str, str]], dict[str, Any]]:
    """L5 호출. 여기서는 다시 보내지 않는다. 다시 보낼지는 dispatch 가 outcome 으로 정한다."""

    def invoke(payload: dict[str, str]) -> dict[str, Any]:
        from botocore.exceptions import ClientError, ConnectTimeoutError, EndpointConnectionError, NoCredentialsError

        try:
            r = client.invoke(FunctionName=function, InvocationType="RequestResponse", Payload=json.dumps(payload).encode("utf-8"))
        except (EndpointConnectionError, ConnectTimeoutError, NoCredentialsError) as e:
            raise CallError(f"L5 연결 실패({type(e).__name__})", "not_sent") from None
        except ClientError as e:
            code = str((e.response.get("Error") or {}).get("Code") or "")
            status = int((e.response.get("ResponseMetadata") or {}).get("HTTPStatusCode") or 0)
            if status == 429 or code == "TooManyRequestsException":
                raise CallError("L5 가 다른 요청을 처리하는 중이다(429)", "throttled") from None
            raise CallError(f"L5 호출 오류({code or status})", "rejected" if 400 <= status < 500 else "unknown") from None
        except Exception as e:  # noqa: BLE001 - 시간 초과 등: 실행됐을 수 있다
            raise CallError(f"L5 응답 없음({type(e).__name__})", "unknown") from None
        try:
            data = json.loads(r["Payload"].read().decode("utf-8"))
        except Exception:  # noqa: BLE001
            data = None
        if r.get("FunctionError") or not isinstance(data, dict) or not isinstance(data.get("result"), str):
            raise CallError("L5 가 정상 응답을 주지 않았다", "unknown")
        return data

    return invoke


def emit(**fields: Any) -> None:
    print(json.dumps({k: mask.value(v) for k, v in fields.items()}, ensure_ascii=False), flush=True)


def serve(make: Callable[[], tuple[Dispatcher, tuple[str, str]]], stop: threading.Event, link: Callable[..., Any] = SocketLink,
          out: Callable[..., None] = emit) -> None:
    """설정 오류가 나면 비밀을 한 번 다시 읽는다. 토큰이 바뀌었으면(교체) 이어서 하고, 그대로면 멈춘다."""
    used: tuple[str, str] | None = None
    while True:
        dispatcher, tokens = make()
        listener = Listener(dispatcher, out)
        listener.stop = stop
        listener.link = link(tokens[1], listener)
        try:
            listener.run()
            return
        except ConfigError as e:
            out(step="listen", result="config_error", reason=str(e))
            if tokens == used or make()[1] == tokens:
                raise
            used = tokens
        finally:
            listener.link.close()


def main() -> int:
    import boto3
    from botocore.config import Config

    from approver.store import S3Store

    try:
        s = settings(os.environ)
        session = boto3.session.Session(region_name=s["AWS_REGION"])
        # 저장은 Slack 의 ACK 기한(3초) 안에 끝나야 하므로 짧게 잡는다. L5 호출은 L5 제한 시간(120초)보다 길게, 재시도 없이(V58)
        s3 = session.client("s3", config=Config(connect_timeout=1, read_timeout=2, retries={"total_max_attempts": 2, "mode": "standard"}))
        lam = session.client("lambda", config=Config(connect_timeout=5, read_timeout=150, retries={"total_max_attempts": 1}))
        sm = session.client("secretsmanager")
        store = S3Store(s3, s["IO_BUCKET"])
        invoke = approver_call(lam, s["IO_APPROVER_FUNCTION"])

        def make() -> tuple[Dispatcher, tuple[str, str]]:
            tokens = slack_tokens(sm, s["IO_LISTENER_SLACK_SECRET"])
            client = slack.Client(lambda: tokens[0])
            return Dispatcher(store, client, invoke, s["IO_SLACK_CHANNEL"], emit), tokens

        stop = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        serve(make, stop)
    except ConfigError as e:
        emit(step="listen", result="stopped", reason=str(e))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
