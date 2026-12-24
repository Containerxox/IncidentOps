"""환경변수 설정. 비밀값(Slack 토큰)은 환경변수에 두지 않고 Secrets Manager 이름만 받는다."""

from __future__ import annotations

import base64
import os
import re
from dataclasses import dataclass
from typing import Mapping

_ID = re.compile(r"^[A-Za-z0-9_./:+=@-]{1,512}$")  # Secrets Manager 이름(incidentops/dev/...)·ARN 허용, 공백·따옴표 불가


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    bucket: str  # 증거 버킷(state/·incidents/·unmatched/)
    agent_space_id: str  # 이 Agent Space 의 이벤트만 처리한다
    slack_channel: str  # 매칭 실패 알림을 게시하는 채널(승인 요청 채널과 같다)
    slack_token_secret: str  # IncidentOps 봇 토큰이 든 Secrets Manager 이름
    eks_cluster: str = ""  # 승인 요청의 대상 확인(읽기)용
    eks_endpoint: str = ""
    eks_ca_pem: str = ""
    region: str = ""
    summary_max_chars: int = 200_000  # [가정] 요약 저장 최대 길이
    clock_skew_seconds: int = 120  # [가정] 조사 생성 시각과 사건 생성 시각 비교 허용 오차
    hint_window_seconds: int = 180  # [가정] 시간 근접 "후보 표시" 창(±3분). 연결 근거로는 쓰지 않는다
    unmatched_claim_seconds: int = 300  # 미매칭 Slack 게시 선점 만료
    reference_system: str = "Event Channel"  # [확인: 2026-12-23 실측] Webhook 으로 만든 작업의 reference.system
    reference_max_delay_seconds: int = 300  # R4: Webhook 전송 완료 뒤 이 시간 안에 만들어진 작업만 reference 로 연결

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Config":
        env = os.environ if env is None else env

        def req(name: str) -> str:
            v = env.get(name, "").strip()
            if not v:
                raise ConfigError(f"{name} 가 필요하다")
            if not _ID.match(v):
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

        try:
            ca_pem = base64.b64decode(env.get("IO_EKS_CA_DATA", "").strip(), validate=True).decode("ascii")
        except ValueError as e:
            raise ConfigError("IO_EKS_CA_DATA 는 base64 PEM 이어야 한다") from e
        if "-----BEGIN CERTIFICATE-----" not in ca_pem:
            raise ConfigError("IO_EKS_CA_DATA 에 인증서가 없다")
        endpoint = env.get("IO_EKS_ENDPOINT", "").strip()
        if not re.fullmatch(r"https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?", endpoint):
            raise ConfigError("IO_EKS_ENDPOINT 가 없거나 형식이 올바르지 않다")

        return cls(
            eks_cluster=req("IO_EKS_CLUSTER"),
            eks_endpoint=endpoint,
            eks_ca_pem=ca_pem,
            region=req("AWS_REGION"),
            bucket=req("IO_BUCKET"),
            agent_space_id=req("IO_AGENT_SPACE_ID"),
            slack_channel=req("IO_SLACK_CHANNEL"),
            slack_token_secret=req("IO_SLACK_TOKEN_SECRET"),
            summary_max_chars=num("IO_SUMMARY_MAX_CHARS", 200_000, 1_000),
            clock_skew_seconds=num("IO_CLOCK_SKEW_SECONDS", 120, 0),
            hint_window_seconds=num("IO_HINT_WINDOW_SECONDS", 180, 0),
            unmatched_claim_seconds=num("IO_UNMATCHED_CLAIM_SECONDS", 300, 30),
            reference_max_delay_seconds=num("IO_REFERENCE_MAX_DELAY_SECONDS", 300, 1),
        )
