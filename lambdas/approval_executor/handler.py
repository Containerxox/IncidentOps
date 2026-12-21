"""Lambda 진입점(handler.lambda_handler). Kiro Crew 가 동기 호출(Invoke)한다. 예약 동시성 1(R5).

요청: {"op": "register_report", "channel": "<채널 ID>", "ts": "<메시지 ts>"}
      {"op": "execute", "channel": "<채널 ID>", "thread_ts": "<정식 스레드 ts>"}
그 밖의 값은 읽지 않는다. 응답은 결과 종류와 사유(마스킹)만 돌려준다.
"""

from __future__ import annotations

import logging
from typing import Any

import boto3

from approver import audit, github, kube, slack
from approver.config import Config
from approver.service import Deps, Service
from approver.store import S3Store

logging.getLogger("approver").setLevel(logging.INFO)
logging.getLogger().setLevel(logging.INFO)

_service: Service | None = None


def build(cfg: Config) -> Service:
    """클라이언트를 만든다(네트워크 호출 없음). 비밀값은 처음 쓸 때 읽는다."""
    session = boto3.session.Session()
    sm = session.client("secretsmanager")
    deps = Deps(
        store=S3Store(session.client("s3"), cfg.bucket),
        slack=slack.Client(lambda: slack.token_from_secret(sm, cfg.slack_token_secret)),
        github=github.Client(cfg.github_repo, lambda: github.app_secret(sm, cfg.github_app_secret)),
        kube=kube.Client(cfg.eks_endpoint, cfg.eks_ca_pem,
                         lambda: kube.eks_token(session.get_credentials(), cfg.eks_cluster, cfg.region)),
    )
    return Service(cfg, deps)


def lambda_handler(event: Any, context: Any) -> dict[str, Any]:
    global _service
    if _service is None:
        _service = build(Config.from_env())
    return _service.handle(event, audit.Executor.of(context))
