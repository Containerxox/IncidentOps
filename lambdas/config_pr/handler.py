"""Lambda 진입점(handler.lambda_handler).

  {"action": "watch"}                                     EventBridge 일정(1분)
  {"incident_id": ..., "state_key": ..., "task_id": ...}   L4 의 비동기 호출

이 함수에는 Slack 과 EKS 권한이 없다. 운영자에게 알리는 것은 Collector 가 한다(state 의 pending_notices).
"""

from __future__ import annotations

import logging
import os
from typing import Any

import boto3

from approver.store import S3Store
from iopr import github
from iopr.common import Deps
from iopr.config import Config, secret_name
from iopr.propose import Proposer
from iopr.watch import Watcher

logging.getLogger().setLevel(logging.INFO)
logging.getLogger("config_pr").setLevel(logging.INFO)


def build(context: Any) -> tuple[Config, Deps]:
    cfg = Config.from_env()
    session = boto3.session.Session()
    sm, s3 = session.client("secretsmanager"), session.client("s3")
    secret_id = secret_name(os.environ, "IO_GITHUB_SECRET")
    bucket = secret_name(os.environ, "IO_BUCKET")
    run = {"request_id": str(getattr(context, "aws_request_id", "")), "log_group": str(getattr(context, "log_group_name", "")),
           "log_stream": str(getattr(context, "log_stream_name", "")), "function": str(getattr(context, "function_name", ""))}
    deps = Deps(store=S3Store(s3, bucket), github=lambda: github.Client(cfg.repo, lambda: github.app_secret(sm, secret_id)), run=run)
    return cfg, deps


def lambda_handler(event: Any, context: Any) -> dict[str, Any]:
    cfg, deps = build(context)
    if isinstance(event, dict) and event.get("action") == "watch":
        return Watcher(cfg, deps).run()
    return Proposer(cfg, deps).run(event if isinstance(event, dict) else {})
