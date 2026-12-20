"""시각 형식. 상태 JSON 은 Collector 와 같은 UTC 밀리초 ISO("2026-12-19T03:00:00.000Z")로 쓴다."""

from __future__ import annotations

from datetime import datetime, timezone


def iso(t: datetime) -> str:
    t = t.astimezone(timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def parse(s: str | None) -> datetime | None:
    """RFC3339 문자열을 읽는다. 비었거나 틀리거나 Go 의 0 시각(0001년)이면 None."""
    if not s or not isinstance(s, str):
        return None
    raw = s.strip()
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    # Go 는 나노초(9자리)까지 쓸 수 있다. fromisoformat 은 6자리까지만 받으므로 자른다.
    if "." in raw:
        head, _, rest = raw.partition(".")
        frac = "".join(ch for ch in rest if ch.isdigit())
        tz = rest[len(frac):]
        raw = f"{head}.{frac[:6]}{tz}" if frac else head + tz
    try:
        t = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    if t.year <= 1:
        return None
    return t.astimezone(timezone.utc)


def now() -> datetime:
    return datetime.now(timezone.utc)
