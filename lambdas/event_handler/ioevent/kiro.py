"""SSM SendCommand 로 Kiro Crew 를 한 번 실행한다.

SendCommand 에는 중복 요청 방지 토큰이 없다 [확인: API 문서]. 같은 요청이 두 번 전달되면 Kiro 가 두 번 실행된다. 그래서:
- SDK 자동 재시도를 끈다(Config retries.total_max_attempts=1). 응답을 못 받은 요청을 SDK 가 다시 보내지 않게 한다.
- "요청이 확실히 처리되지 않은" 경우만 직접 다시 보낸다: 연결 자체 실패(요청 미전송), Throttling(거부됨).
- 응답 시간 초과, 연결 중간 끊김, 5xx 는 실행됐을 수 있으므로 "불확실"로 끝내고 다시 보내지 않는다.
  이후는 Collector 감시 루프의 report_timeout(Kiro 보고서 미등록)이 사람에게 알린다.
- 그 밖의 4xx(InvalidInstanceId, InvalidDocument, AccessDenied, 검증 오류)는 서버가 거부한 것이므로 "실패"다.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass
from typing import Any, Callable

from botocore.config import Config as BotoConfig
from botocore.exceptions import (
    ClientError,
    ConnectionClosedError,
    ConnectTimeoutError,
    EndpointConnectionError,
    ReadTimeoutError,
)

SENT = "sent"
FAILED = "failed"
UNCERTAIN = "uncertain"
MAX_SEND_ATTEMPTS = 3

_THROTTLE = {"ThrottlingException", "Throttling", "TooManyRequestsException", "RequestLimitExceeded"}


def client_config() -> BotoConfig:
    """SSM 클라이언트 설정. total_max_attempts=1 이 "첫 시도 포함 총 1회"다(max_attempts 는 재시도 횟수라 다르다)."""
    return BotoConfig(retries={"total_max_attempts": 1, "mode": "standard"}, connect_timeout=5, read_timeout=30)


@dataclass(frozen=True)
class Result:
    outcome: str
    attempts: int
    command_id: str = ""
    code: str = ""


def send(client: Any, *, instance_id: str, document: str, document_version: str, timeout_seconds: int,
         parameters: dict[str, list[str]], comment: str, sleep: Callable[[float], None] = time.sleep) -> Result:
    for attempt in range(1, MAX_SEND_ATTEMPTS + 1):
        try:
            resp = client.send_command(
                InstanceIds=[instance_id], DocumentName=document, DocumentVersion=document_version, Parameters=parameters,
                TimeoutSeconds=timeout_seconds, Comment=comment[:100])
            cid = ((resp or {}).get("Command") or {}).get("CommandId", "")
            return Result(SENT, attempt, command_id=str(cid))
        except ClientError as e:
            code = str((e.response.get("Error", {}) or {}).get("Code", ""))
            status = int((e.response.get("ResponseMetadata", {}) or {}).get("HTTPStatusCode", 0) or 0)
            if code in _THROTTLE or status == 429:
                last = code or "429"
            elif status >= 500 or status == 0:
                return Result(UNCERTAIN, attempt, code=code or str(status))
            else:
                return Result(FAILED, attempt, code=code or str(status))
        except (ReadTimeoutError, ConnectionClosedError) as e:
            return Result(UNCERTAIN, attempt, code=type(e).__name__)
        except (EndpointConnectionError, ConnectTimeoutError) as e:
            last = type(e).__name__  # 연결을 만들지 못했다: 요청이 서버에 가지 않았다
        except Exception as e:  # noqa: BLE001 - 알 수 없는 오류는 실행됐을 수 있다고 본다
            return Result(UNCERTAIN, attempt, code=type(e).__name__)
        if attempt < MAX_SEND_ATTEMPTS:
            sleep(random.uniform(0.2, 0.5) * attempt)
    return Result(FAILED, MAX_SEND_ATTEMPTS, code=f"not_sent:{last}")
