"""Lambda 진입점(handler.lambda_handler). EventBridge 규칙(aws.aidevops, Investigation*)이 비동기로 호출한다."""

from __future__ import annotations

import json
import logging
import os
from typing import Any

import boto3

from approver import kube
from approver import slack as approver_slack
from approver.config import ProposeConfig
from approver.propose import Deps as ProposeDeps, Proposer
from approver.store import S3Store as ApproverStore
from ioevent import backlog, slack
from ioevent.config import Config
from ioevent.processor import Deps, Processor
from ioevent.store import S3Store

logging.getLogger("ioevent").setLevel(logging.INFO)
logging.getLogger().setLevel(logging.INFO)

_processor: Processor | None = None


def build(cfg: Config) -> Processor:
    """클라이언트를 만든다(네트워크 호출 없음). 비밀값은 처음 쓸 때 읽는다. EKS 권한은 읽기뿐이다."""
    session = boto3.session.Session()
    sm = session.client("secretsmanager")
    s3 = session.client("s3")

    def token() -> str:
        return slack.token_from_secret(sm, cfg.slack_token_secret)

    cluster = kube.Client(cfg.eks_endpoint, cfg.eks_ca_pem, lambda: kube.eks_token(session.get_credentials(), cfg.eks_cluster, cfg.region))
    config_pr = None
    function = os.environ.get("IO_CONFIG_PR_FUNCTION", "").strip()
    if function:
        lambdas = session.client("lambda")

        def config_pr(payload: dict[str, str]) -> None:
            lambdas.invoke(FunctionName=function, InvocationType="Event", Payload=json.dumps(payload).encode())

    proposer = Proposer(ProposeConfig.from_env(),
                        ProposeDeps(store=ApproverStore(s3, cfg.bucket), slack=approver_slack.Client(token), kube=cluster,
                                    config_pr=config_pr))
    deps = Deps(
        store=S3Store(s3, cfg.bucket),
        journal=session.client("devops-agent"),
        backlog=session.client("devops-agent", config=backlog.client_config()),
        proposer=proposer,
        slack=slack.Poster(token, cfg.slack_channel),
    )
    return Processor(cfg, deps)


def lambda_handler(event: Any, context: Any) -> dict[str, Any]:
    global _processor
    if _processor is None:
        _processor = build(Config.from_env())
    return _processor.handle(event)
