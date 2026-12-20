"""S3 객체 저장소(조건부 쓰기). Collector `internal/store` 와 같은 의미를 쓴다. L4 `ioevent/store.py` 사본이다(공통 코드는 두 곳을 함께 고친다).

  생성: If-None-Match: *  -> 이미 있으면 412 -> Precondition
  갱신: If-Match: <ETag>  -> 그사이 바뀌었으면 412(또는 409 ConditionalRequestConflict) -> Precondition
  "없음"은 404 일 때만이다. 403 을 없음으로 보면 잘못된 판단(예: 상태가 없다고 보고 진행)을 하므로 Unavailable 로 돌려준다.
"""

from __future__ import annotations

from typing import Any, Protocol

from botocore.exceptions import BotoCoreError, ClientError


class Precondition(Exception):
    """조건부 쓰기 실패. 다시 읽고 재시도한다."""


class Unavailable(Exception):
    """저장소 오류(권한, 네트워크, 5xx). 판단을 진행하지 않는다."""


class Store(Protocol):
    def get(self, key: str) -> tuple[bytes, str] | None: ...

    def put(self, key: str, data: bytes, *, if_match: str | None = None, if_none_match: bool = False,
            content_type: str = "application/json") -> str: ...

    def list(self, prefix: str) -> list[str]: ...


def _code(e: ClientError) -> tuple[str, int]:
    err = e.response.get("Error", {}) or {}
    status = (e.response.get("ResponseMetadata", {}) or {}).get("HTTPStatusCode", 0) or 0
    return str(err.get("Code", "")), int(status)


class S3Store:
    def __init__(self, client: Any, bucket: str) -> None:
        self._c = client
        self._bucket = bucket

    def get(self, key: str) -> tuple[bytes, str] | None:
        try:
            r = self._c.get_object(Bucket=self._bucket, Key=key)
            return r["Body"].read(), r["ETag"]
        except ClientError as e:
            code, status = _code(e)
            if code in ("NoSuchKey", "404", "NotFound") or status == 404:
                return None
            raise Unavailable(f"get {key}: {code or status}") from e
        except BotoCoreError as e:
            raise Unavailable(f"get {key}: {type(e).__name__}") from e

    def put(self, key: str, data: bytes, *, if_match: str | None = None, if_none_match: bool = False,
            content_type: str = "application/json") -> str:
        args: dict[str, Any] = {"Bucket": self._bucket, "Key": key, "Body": data, "ContentType": content_type}
        if if_match:
            args["IfMatch"] = if_match
        if if_none_match:
            args["IfNoneMatch"] = "*"
        try:
            return self._c.put_object(**args)["ETag"]
        except ClientError as e:
            code, status = _code(e)
            if code in ("PreconditionFailed", "ConditionalRequestConflict") or status in (409, 412):
                raise Precondition(f"put {key}: {code or status}") from e
            raise Unavailable(f"put {key}: {code or status}") from e
        except BotoCoreError as e:
            raise Unavailable(f"put {key}: {type(e).__name__}") from e

    def list(self, prefix: str) -> list[str]:
        keys: list[str] = []
        try:
            for page in self._c.get_paginator("list_objects_v2").paginate(Bucket=self._bucket, Prefix=prefix):
                keys.extend(o["Key"] for o in page.get("Contents", []) or [])
        except ClientError as e:
            code, status = _code(e)
            raise Unavailable(f"list {prefix}: {code or status}") from e
        except BotoCoreError as e:
            raise Unavailable(f"list {prefix}: {type(e).__name__}") from e
        return keys
