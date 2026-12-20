"""HTTPS 호출(표준 라이브러리 urllib). Slack·GitHub·Kubernetes API 가 같이 쓴다.

변경 요청(Pod 삭제, 병합, 상태 기록)은 결과를 세 가지로 나눠야 한다.
  - 응답을 받음: 상태 코드로 판단한다(Response).
  - 보내지 못함(NotSent): DNS 실패, 연결 거부, TLS 인증서 오류. 요청 본문이 서버에 가기 전에 실패했다.
  - 결과 모름(Uncertain): 시간 초과, 연결 끊김 등. 서버가 처리했을 수도 있다. 자동으로 다시 보내지 않는다.
오류 문자열에 헤더(토큰)가 남지 않도록 원인 예외를 끊고 종류 이름만 남긴다.
"""

from __future__ import annotations

import json
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Mapping


class TransportError(Exception):
    pass


class NotSent(TransportError):
    """요청이 서버에 닿지 않았다."""


class Uncertain(TransportError):
    """요청이 처리됐는지 알 수 없다."""


@dataclass
class Response:
    status: int
    data: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)

    def json(self) -> Any:
        try:
            return json.loads(self.data.decode("utf-8")) if self.data else None
        except ValueError:
            return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """리디렉션을 따라가지 않는다(Authorization 헤더가 다른 주소로 가지 않게)."""

    def redirect_request(self, *a: Any, **kw: Any) -> None:
        return None


def call(method: str, url: str, *, headers: Mapping[str, str], body: Any = None, timeout: float = 10.0,
         context: ssl.SSLContext | None = None, max_bytes: int = 5_000_000) -> Response:
    data = None
    hdrs = dict(headers)
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json; charset=utf-8")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    handlers: list[Any] = [_NoRedirect()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as r:  # noqa: S310 - 설정의 https 주소만 쓴다
            return Response(r.status, r.read(max_bytes), dict(r.headers.items()))
    except urllib.error.HTTPError as e:
        try:
            payload = e.read(max_bytes)
        except Exception:  # noqa: BLE001
            payload = b""
        return Response(e.code, payload, dict(e.headers.items()) if e.headers else {})
    except urllib.error.URLError as e:
        reason = e.reason
        if isinstance(reason, (ConnectionRefusedError, socket.gaierror, ssl.SSLCertVerificationError)):
            raise NotSent(f"연결 실패({type(reason).__name__})") from None
        raise Uncertain(f"응답 없음({type(reason).__name__})") from None
    except (ConnectionRefusedError, socket.gaierror, ssl.SSLCertVerificationError) as e:
        raise NotSent(f"연결 실패({type(e).__name__})") from None
    except Exception as e:  # noqa: BLE001 - 시간 초과, 연결 끊김 등
        raise Uncertain(f"응답 없음({type(e).__name__})") from None
