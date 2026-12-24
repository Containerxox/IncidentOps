"""환경변수 설정. 비밀값은 환경변수에 두지 않고 Secrets Manager 이름만 받는다.

IO_PR_TARGETS 는 이 기능이 고칠 수 있는 곳의 허용 목록이다(JSON). 비어 있으면 기능이 꺼진 것과 같다.
  {"<workload>": {"path": "apps/x/deployment.yaml", "deployment": "x", "container": "app", "argo_app": "x", "max": "1Gi"}}
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Mapping

from approver.config import ConfigError

from .manifest import quantity

_NAME = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")
_PATH = re.compile(r"^(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*\.ya?ml$")
_SECRET = re.compile(r"^[A-Za-z0-9_./:+=@-]{1,512}$")


@dataclass(frozen=True)
class Target:
    workload: str
    path: str
    deployment: str
    container: str
    argo_app: str
    max_bytes: int


def targets(raw: str) -> dict[str, Target]:
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
        out = {}
        for wl, v in data.items():
            t = Target(wl, v["path"], v["deployment"], v["container"], v["argo_app"], quantity(v["max"]))
            if not all(_NAME.match(x) for x in (wl, t.deployment, t.container, t.argo_app)) or not _PATH.match(t.path):
                raise ValueError
            out[wl] = t
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ConfigError("IO_PR_TARGETS 형식이 올바르지 않다") from None
    return out


@dataclass(frozen=True)
class Config:
    repo: str
    targets: dict[str, Target] = field(default_factory=dict)
    base_branch: str = "main"
    check_name: str = "pr-check"
    cause_window_seconds: int = 86400  # [가정] limit 을 낮춘 커밋이 이 안에 있어야 "최근 변경"이다
    healthy_seconds: int = 1800  # [가정] 직전 값으로 정상 운영한 최소 시간
    leak_ratio: float = 1.2  # [가정] 정상 구간 후반 사용량이 전반보다 이 배수를 넘으면 누수 의심
    reminder_seconds: int = 86400  # [가정]
    reconcile_seconds: int = 600  # 생성 결과를 모를 때 PR 이 없다고 확정하기까지
    recovery_wait_seconds: int = 7200  # [가정] 병합 뒤 복구 판정을 기다리는 한도

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Config":
        env = os.environ if env is None else env
        repo = env.get("IO_PR_REPO", "").strip()
        if not _REPO.match(repo):
            raise ConfigError("IO_PR_REPO 가 없거나 형식이 올바르지 않다")
        return cls(repo, targets(env.get("IO_PR_TARGETS", "")))


def secret_name(env: Mapping[str, str], name: str) -> str:
    v = env.get(name, "").strip()
    if not _SECRET.match(v):
        raise ConfigError(f"{name} 가 없거나 형식이 올바르지 않다")
    return v
