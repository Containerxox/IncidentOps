"""변경 요청 직전에 인증 준비(토큰 발급·비밀 조회)가 실패하는 경우. 실제 클라이언트 코드로 재현한다."""

from __future__ import annotations

import ssl

import pytest
from fakes import INC, World
from test_clients import Server, srv  # noqa: F401 - fixture
from test_failures import AID, ready_pod
from approver import kube
from approver.service import action_key


class CredentialsError(Exception):
    """botocore 의 NoCredentialsError·ClientError 처럼 이 코드의 예외 계층 밖에 있는 오류."""


def boom():
    raise CredentialsError("cannot load credentials token=abc123")


def rec_of(w: World, aid: str) -> dict:
    return w.store.json(action_key(INC, aid))


def test_kube_token_failure_before_delete_is_failed_not_left_executing(srv: Server) -> None:  # noqa: F811
    w, root = ready_pod()
    w.kube.delete_pod = kube.Client(srv.url, "", boom, context=ssl.create_default_context()).delete_pod
    r = w.execute(root, at=21)
    assert r["result"] == "failed" and not srv.reqs  # 요청을 보내지 않았다
    assert rec_of(w, AID)["status"] == "failed"
    st = w.state()
    assert st["last_action"]["status"] == "failed" and st["approval_executor"]["inflight"] is None
    assert "abc123" not in str(rec_of(w, AID))
