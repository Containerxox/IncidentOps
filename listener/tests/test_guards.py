"""T6 변이 시험에서 빠져 있던 수신기 조건."""

from __future__ import annotations

import io

import pytest
from botocore.exceptions import ClientError
from slack_sdk.errors import SlackApiError

from test_listener import Env  # test_listener 가 import 경로를 잡는다

from fakes import APPROVER, CH, PHRASE, STATE_KEY
from iolistener import __main__ as main_mod
from iolistener import dispatch
from iolistener.link import ConfigError, SocketLink, _Backoff

from approver.slack import SlackError


@pytest.fixture
def e() -> Env:
    env = Env()
    env.connect()
    return env


def records(e: Env) -> list[str]:
    return e.w.store.keys("actions/listener/")


def test_record_taken_by_another_listener_is_not_sent(e: Env) -> None:
    ts = e.approve()
    e.recv(e.payload(ts))
    key = e.l.d.key(ts)
    e.w.slack.on_read = lambda: e.w.store.seed(key, {**e.w.store.json(key), "status": "sending"})
    e.l.tick()
    assert e.calls == []


def test_retry_count_is_limited(e: Env) -> None:
    e.errors = [dispatch.CallError("x", "throttled") for _ in range(dispatch.MAX_TRIES + 2)]
    ts = e.approve()
    e.recv(e.payload(ts))
    for _ in range(dispatch.MAX_TRIES + 2):
        e.l.tick()
        e.w.clock.t += dispatch.RETRY_GAP
    assert len(e.calls) == dispatch.MAX_TRIES and e.rec(ts)["status"] == "gave_up"


def test_sweep_skips_resolved_incident(e: Env) -> None:
    e.approve()
    e.w.edit_state(lambda s: s.update(status="resolved"))
    e.l.hello("x")
    e.l.tick()
    assert records(e) == []


def test_sweep_skips_text_older_than_the_request(e: Env) -> None:
    e.approve()
    e.w.edit_state(lambda s: s["pending_action"].update(message_ts="9999999999.000000"))
    e.l.hello("x")
    e.l.tick()
    assert records(e) == []


def test_sweep_skips_other_approval_id(e: Env) -> None:
    e.w.slack.add(17, "승인 INC-001 AP-00000000", user=APPROVER, thread_ts=e.root)
    e.l.hello("x")
    e.l.tick()
    assert records(e) == []


def test_auth_error_during_sweep_stops(e: Env) -> None:
    def boom() -> None:
        raise SlackError("conversations.replies: invalid_auth")

    e.w.slack.on_read = boom
    e.l.hello("x")
    with pytest.raises(ConfigError):
        e.l.tick()


def test_setting_format_is_checked() -> None:
    env = {"IO_BUCKET": "io-evidence", "IO_SLACK_CHANNEL": "incidents", "IO_LISTENER_SLACK_SECRET": "a/b",
           "IO_APPROVER_FUNCTION": "fn", "AWS_REGION": "ap-northeast-2"}
    with pytest.raises(ConfigError, match="IO_SLACK_CHANNEL"):
        main_mod.settings(env)


class Lambda:
    def __init__(self, result) -> None:
        self.result = result

    def invoke(self, **kw):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.mark.parametrize("result,outcome", [
    (ClientError({"Error": {"Code": "TooManyRequestsException"}, "ResponseMetadata": {"HTTPStatusCode": 429}}, "Invoke"), "throttled"),
    ({"FunctionError": "Unhandled", "Payload": io.BytesIO(b'{"result": "executed"}')}, "unknown"),
])
def test_lambda_outcomes(result, outcome: str) -> None:
    with pytest.raises(dispatch.CallError) as err:
        main_mod.approver_call(Lambda(result), "fn")({"op": "execute"})
    assert err.value.outcome == outcome


class Sink:
    def hello(self, reason: str) -> None:
        pass


def test_connection_without_hello_is_not_up() -> None:
    link = SocketLink("xapp-test", Sink(), base_url="http://127.0.0.1:9/")
    link.c.is_connected = lambda: True
    try:
        assert not link.up()
    finally:
        link.close()


def test_temporary_slack_error_is_not_fatal() -> None:
    link = SocketLink("xapp-test", Sink(), base_url="http://127.0.0.1:9/")

    def fail(**kw):
        raise SlackApiError("x", {"error": "internal_error"})

    link.c.web_client.apps_connections_open = fail
    try:
        with pytest.raises(_Backoff):
            link.c.issue_new_wss_url()
        assert link.c.fatal == "" and link.c.error == "internal_error"
    finally:
        link.close()
