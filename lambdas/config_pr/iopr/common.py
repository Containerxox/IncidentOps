"""propose·watch 가 함께 쓰는 것: 의존 객체, 상태 갱신, Slack 알림 요청(게시는 Collector 가 한다)."""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from approver import mask, timeutil
from approver.state import Gone, mutate
from approver.store import Store, Unavailable

from .audit import safe
from .config import Config

log = logging.getLogger("config_pr")


@dataclass
class Deps:
    store: Store
    github: Callable[[], Any]  # 호출마다 새 client(trace 를 요청별로 남긴다)
    now: Callable[[], datetime] = timeutil.now
    sleep: Callable[[float], None] = time.sleep
    run: dict[str, str] = field(default_factory=dict)


def emit(msg: str, **fields: Any) -> None:
    log.info(json.dumps({"msg": msg, **mask.value(fields)}, ensure_ascii=False, default=str))


def update_state(d: Deps, cfg: Config, key: str, inc: str, config_pr: dict[str, Any] | None = None,
                 notice: str = "", detail: str = "", extra: Callable[[dict[str, Any]], None] | None = None) -> bool:
    """사건 상태에 config_pr 을 합치고 알림을 한 번만 추가한다. 사건이 바뀌었으면 쓰지 않는다."""
    done = False

    def fn(s: dict[str, Any]) -> bool:
        nonlocal done
        if s.get("incident_id") != inc:
            return False
        if config_pr is not None:
            cur = s.get("config_pr") if isinstance(s.get("config_pr"), dict) else {}
            s["config_pr"] = safe({**cur, **config_pr, "updated_at": timeutil.iso(d.now())})
        if notice:
            nid = f"{notice}-{inc}"
            sent = s.get("notices") if isinstance(s.get("notices"), dict) else {}
            if not sent.get(nid):
                sent[nid] = timeutil.iso(d.now())
                s["notices"] = sent
                pending = s.get("pending_notices") if isinstance(s.get("pending_notices"), list) else []
                pending.append({"id": nid, "kind": notice, **({"detail": mask.cut(detail, 300)} if detail else {})})
                s["pending_notices"] = pending
        if extra:
            extra(s)
        done = True
        return True

    try:
        mutate(d.store, key, fn, sleep=d.sleep)
    except (Gone, Unavailable) as e:
        emit("상태 갱신 실패", incident=inc, error=mask.err(e))
        return False
    return done
