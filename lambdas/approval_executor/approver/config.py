"""환경변수 설정. 비밀값(Slack 토큰)은 환경변수에 두지 않고 Secrets Manager 이름만 받는다.

실행 범위를 정하는 값(대상 네임스페이스, Alertmanager 서비스, 대상 workload)은 환경변수로 바꿀 수 없게 코드에 고정한다.
예외는 IO_TEST_WORKLOADS 하나다. 실환경 시험(T7) 동안만 시험용 Deployment 이름을 더한다. 기본값은 빈 값이고 실제 서비스 이름은 넣을 수 없다.
"""

from __future__ import annotations

import base64
import os
import re
from dataclasses import dataclass
from typing import Mapping

_ID = re.compile(r"^[A-Za-z0-9_./:+=@-]{1,512}$")  # Secrets Manager 이름·ARN, 채널 ID 등. 공백·따옴표 불가
_SLACK_ID = re.compile(r"^[A-Z0-9]{5,20}$")  # Slack 채널·사용자·봇 ID(C…, U…, W…, B…)
_CLUSTER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
_ENDPOINT = re.compile(r"^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$")
_K8S_NAME = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")

# ---- 코드에 고정한 실행 범위 ----
TARGET_NAMESPACE = "parking-guardian"  # R4-1: Pod 삭제는 이 네임스페이스만
ALERTMANAGER_NAMESPACE = "monitoring"
# kube-prometheus-stack(fullnameOverride=monitoring)이 만드는 Alertmanager Service 와 포트. RBAC resourceNames 와 같은 값이어야 한다.
ALERTMANAGER_SERVICE = "monitoring-alertmanager:9093"
ALERTMANAGER_ALERTS_PATH = "api/v2/alerts"  # 읽기(GET)만 한다
WORKLOADS = ("backend", "frontend", "inference-worker", "relay")  # Pod 삭제를 검토하는 실제 서비스
MIN_UNREADY_SECONDS = 300  # NotReady 는 이 시간 넘게 이어지고 컨테이너 재시작이 없을 때만 대상이다(kubelet 자체 복구를 먼저 둔다)


class ConfigError(ValueError):
    pass


def test_workloads(raw: str) -> frozenset[str]:
    names = frozenset(x.strip() for x in raw.split(",") if x.strip())
    if any(not _K8S_NAME.match(x) or x in WORKLOADS for x in names):
        raise ConfigError("IO_TEST_WORKLOADS 는 실제 서비스가 아닌 Deployment 이름이어야 한다")
    return names


@dataclass(frozen=True)
class ProposeConfig:
    """L4 의 승인 요청에 필요한 값."""

    slack_channel: str
    approval_bot_id: str
    test_workloads: frozenset[str] = frozenset()
    approval_window_seconds: int = 1800  # 승인 요청 문구에 적는 값. 판정은 L5 가 한다
    pr_workloads: frozenset[str] = frozenset()  # 설정 복원 Draft PR 을 검토할 workload. 비어 있으면 기능이 꺼져 있다

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "ProposeConfig":
        env = os.environ if env is None else env
        vals = {}
        for name in ("IO_SLACK_CHANNEL", "IO_APPROVAL_BOT_ID"):
            vals[name] = env.get(name, "").strip()
            if not _SLACK_ID.match(vals[name]):
                raise ConfigError(f"{name} 가 없거나 형식이 올바르지 않다")
        raw = env.get("IO_APPROVAL_WINDOW_SECONDS", "").strip() or "1800"
        if not raw.isdigit() or int(raw) < 60:
            raise ConfigError("IO_APPROVAL_WINDOW_SECONDS 는 60 이상의 정수여야 한다")
        pr = frozenset(x.strip() for x in env.get("IO_PR_WORKLOADS", "").split(",") if x.strip())
        if any(not _K8S_NAME.match(x) for x in pr):
            raise ConfigError("IO_PR_WORKLOADS 형식이 올바르지 않다")
        return cls(vals["IO_SLACK_CHANNEL"], vals["IO_APPROVAL_BOT_ID"], test_workloads(env.get("IO_TEST_WORKLOADS", "")), int(raw), pr)


@dataclass(frozen=True)
class Config:
    bucket: str  # 증거 버킷(state/·actions/)
    slack_channel: str  # 사건 채널 ID. 승인과 보고서는 이 채널에서만 받는다
    slack_token_secret: str  # IncidentOps 봇 토큰(channels:history, chat:write)이 든 Secrets Manager 이름
    approval_bot_id: str  # IncidentOps 봇의 bot_id. 이 봇이 쓴 승인 요청만 인정한다
    approvers: frozenset[str]  # 승인자 Slack 사용자 ID 목록
    eks_cluster: str  # EKS 토큰의 x-k8s-aws-id 값(클러스터 이름)
    eks_endpoint: str  # EKS API 주소(private endpoint). Terraform 이 넘긴다
    eks_ca_pem: str  # EKS 클러스터 CA(PEM). 비밀값이 아니다
    region: str
    approval_window_seconds: int = 1800  # [가정] 승인 유효 시간 30분
    clock_skew_seconds: int = 120  # [가정] Slack ts 와 상태 시각 비교 허용 오차
    stale_seconds: int = 300  # [가정] 실행 기록이 executing 으로 이 시간 넘게 남으면 이전 실행이 중단된 것으로 본다(Lambda 제한 시간보다 길게)
    test_workloads: frozenset[str] = frozenset()

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Config":
        env = os.environ if env is None else env

        def req(name: str, pattern: re.Pattern[str] = _ID) -> str:
            v = env.get(name, "").strip()
            if not v:
                raise ConfigError(f"{name} 가 필요하다")
            if not pattern.match(v):
                raise ConfigError(f"{name} 형식이 올바르지 않다")
            return v

        def num(name: str, default: int, minimum: int) -> int:
            raw = env.get(name, "").strip()
            if not raw:
                return default
            try:
                n = int(raw)
            except ValueError as e:
                raise ConfigError(f"{name} 는 정수여야 한다") from e
            if n < minimum:
                raise ConfigError(f"{name} 는 {minimum} 이상이어야 한다")
            return n

        approvers = frozenset(a.strip() for a in env.get("IO_APPROVERS", "").split(",") if a.strip())
        if not approvers:
            raise ConfigError("IO_APPROVERS 가 필요하다")
        if any(not _SLACK_ID.match(a) for a in approvers):
            raise ConfigError("IO_APPROVERS 형식이 올바르지 않다")
        ca_raw = env.get("IO_EKS_CA_DATA", "").strip()
        try:
            ca_pem = base64.b64decode(ca_raw, validate=True).decode("ascii")
        except ValueError as e:
            raise ConfigError("IO_EKS_CA_DATA 는 base64 PEM 이어야 한다") from e
        if "-----BEGIN CERTIFICATE-----" not in ca_pem:
            raise ConfigError("IO_EKS_CA_DATA 에 인증서가 없다")

        return cls(
            bucket=req("IO_BUCKET"),
            slack_channel=req("IO_SLACK_CHANNEL", _SLACK_ID),
            slack_token_secret=req("IO_SLACK_TOKEN_SECRET"),
            approval_bot_id=req("IO_APPROVAL_BOT_ID", _SLACK_ID),
            approvers=approvers,
            eks_cluster=req("IO_EKS_CLUSTER", _CLUSTER),
            eks_endpoint=req("IO_EKS_ENDPOINT", _ENDPOINT),
            eks_ca_pem=ca_pem,
            region=req("AWS_REGION"),
            approval_window_seconds=num("IO_APPROVAL_WINDOW_SECONDS", 1800, 60),
            clock_skew_seconds=num("IO_CLOCK_SKEW_SECONDS", 120, 0),
            stale_seconds=num("IO_STALE_SECONDS", 300, 60),
            test_workloads=test_workloads(env.get("IO_TEST_WORKLOADS", "")),
        )
