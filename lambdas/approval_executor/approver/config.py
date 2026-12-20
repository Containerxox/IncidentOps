"""환경변수 설정. 비밀값(Slack 토큰, GitHub App 개인 키)은 환경변수에 두지 않고 Secrets Manager 이름만 받는다.

실행 범위를 정하는 값(대상 네임스페이스, Alertmanager 서비스, 허용 경로, 필수 검사 이름)은 환경변수로 바꿀 수 없게 코드에 고정한다.
환경변수가 바뀌어도 허용 범위가 넓어지지 않게 하기 위해서다. 바꾸려면 코드 변경과 검토를 거친다.
"""

from __future__ import annotations

import base64
import os
import re
from dataclasses import dataclass
from typing import Mapping

_ID = re.compile(r"^[A-Za-z0-9_./:+=@-]{1,512}$")  # Secrets Manager 이름·ARN, 채널 ID 등. 공백·따옴표 불가
_SLACK_ID = re.compile(r"^[A-Z0-9]{5,20}$")  # Slack 채널·사용자·봇 ID(C…, U…, W…, B…)
_REPO = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_LOGIN = re.compile(r"^[A-Za-z0-9-]{1,80}\[bot\]$")  # GitHub App 이 만든 PR 의 작성자 login
_CLUSTER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
_ENDPOINT = re.compile(r"^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$")

# ---- 코드에 고정한 실행 범위 ----
TARGET_NAMESPACE = "parking-guardian"  # R4-1: Pod 삭제는 이 네임스페이스만
ALERTMANAGER_NAMESPACE = "monitoring"
# kube-prometheus-stack(fullnameOverride=monitoring)이 만드는 Alertmanager Service 와 포트. RBAC resourceNames 와 같은 값이어야 한다.
ALERTMANAGER_SERVICE = "monitoring-alertmanager:9093"
ALERTMANAGER_ALERTS_PATH = "api/v2/alerts"  # 읽기(GET)만 한다
BASE_BRANCH = "main"
APPROVAL_CONTEXT = "incidentops/approval"  # 브랜치 보호 필수 검사(expected source = Approver App)
CHECK_RENDER = "check-render"  # 브랜치 보호 필수 검사(PR 검증 워크플로)
CHECK_RENDER_APP = "github-actions"  # check-render 결과로 인정하는 App(다른 App 이 같은 이름으로 만든 검사는 무시)
# R3-4: 변경 허용 경로 -> Argo CD 앱(Config 저장소 argocd/envs/dev/apps 의 source.path 와 같다)
ALLOWED_PATHS = {
    "apps/parking-guardian/overlays/dev/": "parking-guardian",
    "platform/karpenter-config/overlays/dev/": "karpenter-config",
    "platform/monitoring/overlays/dev/": "monitoring-config",
}

# ---- R3-8: 승인 대상 workload 와 실제 변경 매니페스트의 관계 ----
# Parking Guardian Config 저장소 구조(2026-12-20 읽기 전용 확인). 구조가 바뀌면 이 표를 코드 변경으로 고친다.
# 자동 병합은 앱마다 아래 파일 하나의 "수정"만 허용한다. 그 밖의 파일·추가·삭제는 관계를 확정할 수 없으므로 거부한다.
#   - parking-guardian: dev overlay 에서 환경값(images·patches 등)을 두는 곳은 overlays/dev/env/kustomization.yaml 하나다.
#     같은 폴더의 config.env 는 Terraform 출력으로 생성하는 파일이고, overlays/dev/kustomization.yaml 은 env·component 연결만 한다.
#   - karpenter-config: overlays/dev/kustomization.yaml 의 patches(NodePool·EC2NodeClass)
#   - monitoring-config: workload 와 매니페스트의 관계를 확정할 규칙이 없다 -> 자동 병합하지 않는다(사람이 직접 병합)
EDITABLE_FILE = {
    "parking-guardian": "apps/parking-guardian/overlays/dev/env/kustomization.yaml",
    "karpenter-config": "platform/karpenter-config/overlays/dev/kustomization.yaml",
}
# 바꿀 수 있는 kustomization 최상위 항목(그 밖의 항목이 바뀌면 거부)
EDITABLE_KEYS = {"parking-guardian": ("images", "patches"), "karpenter-config": ("patches",)}
# 이미지 -> 그 이미지를 쓰는 workload(base 매니페스트 기준). 둘 이상이 쓰는 이미지는 한 workload 의 변경으로 볼 수 없다.
#   backend 이미지는 backend Deployment, relay Deployment, backend-migrate Job 이 함께 쓴다.
IMAGE_USERS = {
    "parking-guardian/backend": ("backend", "relay", "backend-migrate"),
    "parking-guardian/frontend": ("frontend",),
    "parking-guardian/inference-worker": ("inference-worker",),
}
# workload -> patch 대상으로 인정하는 객체(kind, name). base 의 HPA(backend)·ScaledObject(inference-worker) 포함.
WORKLOAD_OBJECTS = {
    "backend": (("Deployment", "backend"), ("HorizontalPodAutoscaler", "backend")),
    "frontend": (("Deployment", "frontend"),),
    "inference-worker": (("Deployment", "inference-worker"), ("ScaledObject", "inference-worker")),
    "relay": (("Deployment", "relay"),),
}
# karpenter-limit 사건의 workload 는 NodePool 이름이다(L1 규칙 label_replace nodepool -> workload). 노드 사건(node-*)의 workload 는
# 노드 이름이라 NodePool 과의 관계를 확정할 수 없다 -> 자동 병합 거부. EC2NodeClass(default)는 모든 NodePool 이 함께 쓰므로 거부.
NODEPOOLS = ("general", "inference")
MAX_MANIFEST_BYTES = 100_000


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    bucket: str  # 증거 버킷(state/·actions/)
    slack_channel: str  # 사건 채널 ID. 승인과 보고서는 이 채널에서만 받는다
    slack_token_secret: str  # IncidentOps 봇 토큰(channels:history, chat:write)이 든 Secrets Manager 이름
    kiro_bot_id: str  # Kiro Slack 앱의 bot_id. 이 봇이 쓴 보고서만 등록한다(V32)
    approvers: frozenset[str]  # 승인자 Slack 사용자 ID 목록
    github_app_secret: str  # Approver GitHub App(app_id·installation_id·private_key)이 든 Secrets Manager 이름
    github_repo: str  # Config 저장소(owner/name)
    kiro_github_login: str  # Kiro GitHub App 이 만든 PR 의 작성자 login("<slug>[bot]")
    eks_cluster: str  # EKS 토큰의 x-k8s-aws-id 값(클러스터 이름)
    eks_endpoint: str  # EKS API 주소(private endpoint). Terraform 이 넘긴다
    eks_ca_pem: str  # EKS 클러스터 CA(PEM). 비밀값이 아니다
    region: str
    approval_window_seconds: int = 1800  # [가정] 승인 유효 시간 30분
    clock_skew_seconds: int = 120  # [가정] Slack ts 와 상태 시각 비교 허용 오차
    stale_seconds: int = 300  # [가정] 실행 기록이 executing 으로 이 시간 넘게 남으면 이전 실행이 중단된 것으로 본다(Lambda 제한 시간보다 길게)
    max_pr_files: int = 30  # [가정] 이보다 많은 파일을 바꾸는 PR 은 승인 대상으로 받지 않는다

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
            kiro_bot_id=req("IO_KIRO_BOT_ID", _SLACK_ID),
            approvers=approvers,
            github_app_secret=req("IO_GITHUB_APP_SECRET"),
            github_repo=req("IO_GITHUB_REPO", _REPO),
            kiro_github_login=req("IO_KIRO_GITHUB_LOGIN", _LOGIN),
            eks_cluster=req("IO_EKS_CLUSTER", _CLUSTER),
            eks_endpoint=req("IO_EKS_ENDPOINT", _ENDPOINT),
            eks_ca_pem=ca_pem,
            region=req("AWS_REGION"),
            approval_window_seconds=num("IO_APPROVAL_WINDOW_SECONDS", 1800, 60),
            clock_skew_seconds=num("IO_CLOCK_SKEW_SECONDS", 120, 0),
            stale_seconds=num("IO_STALE_SECONDS", 300, 60),
            max_pr_files=num("IO_MAX_PR_FILES", 30, 1),
        )
