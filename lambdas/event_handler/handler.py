"""Lambda 진입점(handler.lambda_handler). EventBridge 규칙(aws.aidevops, Investigation*)이 비동기로 호출한다."""

from __future__ import annotations

import logging
from typing import Any

import boto3

from ioevent import backlog, kiro, slack
from ioevent.config import Config
from ioevent.processor import Deps, Processor
from ioevent.store import S3Store

logging.getLogger("ioevent").setLevel(logging.INFO)
logging.getLogger().setLevel(logging.INFO)

_processor: Processor | None = None


def build(cfg: Config) -> Processor:
    """클라이언트를 만든다(네트워크 호출 없음). SSM 만 자동 재시도를 끈다(kiro.client_config)."""
    sm = boto3.client("secretsmanager")
    poster = slack.Poster(lambda: slack.token_from_secret(sm, cfg.slack_token_secret), cfg.slack_channel)
    deps = Deps(
        store=S3Store(boto3.client("s3"), cfg.bucket),
        journal=boto3.client("devops-agent"),
        backlog=boto3.client("devops-agent", config=backlog.client_config()),
        ssm=boto3.client("ssm", config=kiro.client_config()),
        slack=poster,
    )
    return Processor(cfg, deps)


def lambda_handler(event: Any, context: Any) -> dict[str, Any]:
    global _processor
    if _processor is None:
        _processor = build(Config.from_env())
    return _processor.handle(event)
