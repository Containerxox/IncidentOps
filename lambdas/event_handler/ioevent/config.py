"""환경변수 설정. 비밀값(Slack 토큰)은 환경변수에 두지 않고 Secrets Manager 이름만 받는다."""

from __future__ import annotations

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
    kiro_instance_id: str  # SSM 대상 Kiro Crew EC2
    ssm_document: str  # Kiro 호출용 SSM 문서(TF-IO aws_ssm_document.kiro_run)
    # 실행할 문서 버전 번호(안 B, 2026-12-23). Terraform 이 검증해 올린 latest_version 을 넣는다.
    # $DEFAULT·$LATEST 는 받지 않는다: 콘솔에서 기본 버전을 바꾸거나 새 버전을 만들어도 L4 는 이 번호만 실행한다
    ssm_document_version: str
    slack_channel: str  # INC 매칭 실패만 직접 게시하는 채널
    slack_token_secret: str  # IncidentOps 봇 토큰이 든 Secrets Manager 이름
    ssm_timeout_seconds: int = 600  # [가정] 이 시간 안에 시작하지 못하면 SSM 이 실행하지 않는다(최소 30)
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

        def version(raw: str) -> str:
            if not re.fullmatch(r"[1-9][0-9]{0,8}", raw):
                raise ConfigError("IO_SSM_DOCUMENT_VERSION 은 문서 버전 번호(1 이상 정수)여야 한다($DEFAULT·$LATEST 불가)")
            return raw

        return cls(
            bucket=req("IO_BUCKET"),
            agent_space_id=req("IO_AGENT_SPACE_ID"),
            kiro_instance_id=req("IO_KIRO_INSTANCE_ID"),
            ssm_document=req("IO_SSM_DOCUMENT"),
            ssm_document_version=version(req("IO_SSM_DOCUMENT_VERSION")),
            slack_channel=req("IO_SLACK_CHANNEL"),
            slack_token_secret=req("IO_SLACK_TOKEN_SECRET"),
            ssm_timeout_seconds=num("IO_SSM_TIMEOUT_SECONDS", 600, 30),
            summary_max_chars=num("IO_SUMMARY_MAX_CHARS", 200_000, 1_000),
            clock_skew_seconds=num("IO_CLOCK_SKEW_SECONDS", 120, 0),
            hint_window_seconds=num("IO_HINT_WINDOW_SECONDS", 180, 0),
            unmatched_claim_seconds=num("IO_UNMATCHED_CLAIM_SECONDS", 300, 30),
            reference_max_delay_seconds=num("IO_REFERENCE_MAX_DELAY_SECONDS", 300, 1),
        )
