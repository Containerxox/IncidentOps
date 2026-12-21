"""EC2 설정(/etc/incidentops/kiro.json)과 고정 경로. 비밀값은 넣지 않고 Secrets Manager 이름만 둔다.

실행 범위(경로, 허용 파일, 장애별 조치)는 설정으로 바꿀 수 없게 코드에 둔다. 값의 형식은 L5 config 와 같은 규칙으로 검사한다.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

PATH = "/etc/incidentops/kiro.json"
BASE = Path("/var/lib/iokiro")

INC = re.compile(r"^INC-[0-9]{3,12}$")
RID = re.compile(r"^rq-[0-9a-f]{16}$")
STATE_KEY = re.compile(r"^state/open/(?:[A-Za-z0-9][A-Za-z0-9._-]{0,99}/){4}[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.json$")
SUMMARY_KEY = re.compile(r"^incidents/[A-Za-z0-9][A-Za-z0-9._/-]{0,700}/investigation_summary\.md$")
TASK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
COMMAND = re.compile(r"^[A-Za-z0-9-]{1,64}$")

_NAME = re.compile(r"^[A-Za-z0-9_./:+=@-]{1,512}$")
_RULES = {
    "region": re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]$"),
    "bucket": re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"),
    "slack_channel": re.compile(r"^[CG][A-Z0-9]{4,19}$"),
    "slack_token_secret": _NAME,
    "github_app_secret": _NAME,
    "github_repo": re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$"),
    "approver_function": re.compile(r"^[A-Za-z0-9_-]{1,64}$"),
    "eks_cluster": re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$"),
    "eks_endpoint": re.compile(r"^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$"),
    "eks_ca_data": re.compile(r"^[A-Za-z0-9+/=]{100,20000}$"),
}


class SettingsError(ValueError):
    pass


class ConfigError(Exception):
    """사람이 고쳐야 하는 설정·인증 오류. 다시 시도하지 않고 멈춘다. 문장에 비밀값을 넣지 않는다."""


@dataclass(frozen=True)
class Settings:
    region: str
    bucket: str
    slack_channel: str
    slack_token_secret: str
    github_app_secret: str
    github_repo: str
    approver_function: str  # 승인 실행 Lambda(L5) 이름. Kiro 역할이 호출할 수 있는 유일한 함수다
    eks_cluster: str
    eks_endpoint: str
    eks_ca_data: str
    # Config 브랜치 보호(H17)와 거부 시험이 끝나기 전에는 PR 을 만들지 않는다. 기본값은 꺼짐이다.
    config_pr_enabled: bool = False

    @property
    def ca_pem(self) -> str:
        return base64.b64decode(self.eks_ca_data).decode("ascii")


def load(path: str | os.PathLike[str] = PATH) -> Settings:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SettingsError(f"설정을 읽을 수 없다({type(e).__name__})") from None
    if not isinstance(raw, dict) or set(raw) - set(_RULES) - {"config_pr_enabled"}:
        raise SettingsError("설정에 모르는 항목이 있다")
    for k, rule in _RULES.items():
        if not isinstance(raw.get(k), str) or not rule.fullmatch(raw[k]):
            raise SettingsError(f"설정 {k} 가 없거나 형식이 올바르지 않다")
    if not isinstance(raw.get("config_pr_enabled", False), bool):
        raise SettingsError("설정 config_pr_enabled 는 true 또는 false 여야 한다")
    return Settings(**raw)


@dataclass(frozen=True)
class Paths:
    """작업 폴더. AI(kiro 사용자)는 current 를 읽기만 하고, 나머지는 iokiro 만 읽는다."""

    base: Path = BASE

    @property
    def current(self) -> Path:
        return self.base / "current"

    @property
    def hook(self) -> Path:
        return self.base / "hook"

    @property
    def done(self) -> Path:
        return self.base / "done"

    @property
    def audit(self) -> Path:
        return self.base / "audit"

    @property
    def state(self) -> Path:
        return self.base / "state"


def write_json(path: Path, data: object, mode: int = 0o600) -> None:
    """임시 파일에 쓰고 fsync 한 뒤 바꿔치기한다. 도중에 꺼져도 반쯤 쓴 파일이 남지 않는다."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    if os.name == "posix":
        d = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(d)
        finally:
            os.close(d)


def read_json(path: Path) -> dict[str, object] | None:
    try:
        v = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    return v if isinstance(v, dict) else None
