"""승인 수신기: 수신·기록·ACK, 중복, 재시작, 재연결 확인, 429 재전달, 결과 불명, 비밀 형식. L5 는 실제 코드다."""

from __future__ import annotations

import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT / "listener", ROOT / "lambdas" / "approval_executor", ROOT / "lambdas" / "approval_executor" / "tests",
          Path(__file__).resolve().parent):
    sys.path.insert(0, str(p))

from fake_slack import APP, BOT, TICKET  # noqa: E402,F401
from fakes import APPROVER, CH, PHRASE, POD, UID, World  # noqa: E402
from iolistener import __main__ as main_mod  # noqa: E402
from iolistener.dispatch import MAX_TRIES, CallError, Dispatcher, classify  # noqa: E402
from iolistener.link import ConfigError  # noqa: E402
from iolistener.listen import Listener  # noqa: E402

from approver.store import Unavailable  # noqa: E402


class Link:
    on = True

    def up(self):
        return self.on

    def reason(self):
        return "ConnectionResetError"

    def keep(self):
        pass


class Env:
    def __init__(self) -> None:
        self.w = World()
        self.root = self.w.registered()
        self.calls: list[dict] = []
        self.errors: list[CallError] = []
        self.out: list[dict] = []
        self.acks: list[int] = []
        self.mono = 1000.0
        self.new()

    def invoke(self, payload):
        self.calls.append(payload)
        if self.errors:
            raise self.errors.pop(0)
        return self.w.svc().handle(payload)

    def new(self) -> Listener:
        d = Dispatcher(self.w.store, self.w.slack, self.invoke, CH, lambda **k: self.out.append(k), now=self.w.clock)
        self.l = Listener(d, lambda **k: self.out.append(k), clock=lambda: self.mono)
        self.l.link = Link()
        return self.l

    def connect(self) -> None:
        self.l.hello("")
        self.l.tick()

    def approve(self, minutes: float = 17, **kw) -> str:
        ts = self.w.approve(self.root, minutes, **kw)
        self.w.clock.at(minutes + 0.5)
        return ts

    def payload(self, ts: str, eid: str = "Ev01", **over):
        ev = {"type": "message", "channel": CH, "user": APPROVER, "text": PHRASE, "ts": ts, "thread_ts": self.root, **over}
        return {"type": "event_callback", "event_id": eid, "event": {k: v for k, v in ev.items() if v is not None}}

    def recv(self, p) -> None:
        self.l.receive(p, lambda: self.acks.append(1))

    def rec(self, ts: str) -> dict:
        return self.w.store.json(self.l.d.key(ts))


@pytest.fixture
def e() -> Env:
    env = Env()
    env.connect()
    return env


def test_event_is_saved_acked_then_executes_once(e: Env) -> None:
    ts = e.approve()
    e.recv(e.payload(ts))
    assert e.acks == [1] and e.rec(ts)["status"] == "waiting" and e.calls == []  # ACK 는 L5 를 기다리지 않는다
    e.l.tick()
    assert e.calls == [{"op": "execute", "channel": CH, "thread_ts": e.root}]
    assert e.w.kube.deletes == [(POD, UID)] and e.rec(ts)["status"] == "answered" and e.rec(ts)["l5_result"] == "executed"
    e.recv(e.payload(ts, "Ev02"))
    e.l.hello("x")
    e.l.tick()
    assert len(e.calls) == 1 and e.acks == [1, 1]


@pytest.mark.parametrize("over", [{"channel": "C0OTHER"}, {"bot_id": "B1", "user": None}, {"thread_ts": None},
                                  {"edited": {"user": APPROVER}}, {"text": "inference-worker 승인"}, {"text": PHRASE + " 부탁"}])
def test_ignored_events_are_acked_and_not_forwarded(e: Env, over) -> None:
    ts = e.approve()
    e.recv(e.payload(ts, **over))
    e.l.tick()
    assert e.acks == [1] and e.calls == [] and not e.w.store.keys("actions/listener/")


def test_classify_reads_ids() -> None:
    kind, info = classify({"type": "event_callback", "event_id": "Ev1", "event": {"type": "message", "channel": CH, "user": "U1",
                          "text": PHRASE, "ts": "1800000000.000001", "thread_ts": "1800000000.000000"}}, CH)
    assert kind == "approval" and info["incident_id"] == "INC-001" and info["approval_id"].startswith("AP-")


def test_wrong_approver_is_left_to_l5(e: Env) -> None:
    ts = e.approve(user="U0STRANGER")
    e.recv(e.payload(ts, user="U0STRANGER"))
    e.l.tick()
    assert len(e.calls) == 1 and e.rec(ts)["l5_result"] == "rejected" and not e.w.kube.deletes


def test_edited_after_event_is_not_forwarded(e: Env) -> None:
    ts = e.approve()
    e.recv(e.payload(ts))
    e.w.slack.msgs[ts]["edited"] = {"user": APPROVER}
    e.l.tick()
    assert e.calls == [] and e.rec(ts)["status"] == "ignored"


def test_approval_missed_while_down_is_found_on_reconnect(e: Env) -> None:
    ts = e.approve()
    e.l.hello("connection_closed")
    e.l.tick()
    assert len(e.calls) == 1 and e.rec(ts)["source"] == "reconnect" and e.w.kube.deletes


def test_polls_only_while_down(e: Env) -> None:
    e.approve()
    e.l.tick()
    e.mono += 600
    e.l.tick()
    assert e.calls == []  # 연결이 정상이면 조회하지 않는다
    e.l.link.on = False
    e.l.tick()
    e.mono += 61
    e.l.tick()
    assert len(e.calls) == 1


def test_save_failure_is_not_acked_and_found_later(e: Env) -> None:
    ts = e.approve()

    def fail(key, kw):
        if key.startswith("actions/listener/"):
            raise Unavailable(key)

    e.w.store.before_put = fail
    e.recv(e.payload(ts))
    assert e.acks == [] and e.calls == []
    e.w.store.before_put = None
    e.mono += 61
    e.l.tick()
    assert len(e.calls) == 1


@pytest.mark.parametrize("outcome", ["throttled", "not_sent"])
def test_retried_only_when_surely_not_executed(e: Env, outcome: str) -> None:
    e.errors = [CallError("x", outcome)]
    ts = e.approve()
    e.recv(e.payload(ts))
    e.l.tick()
    assert e.rec(ts)["status"] == "waiting" and len(e.calls) == 1
    e.l.tick()
    assert len(e.calls) == 1  # 간격 안에는 다시 부르지 않는다
    e.w.clock.at(19)
    e.l.tick()
    assert len(e.calls) == 2 and e.w.kube.deletes


def test_retry_stops_when_window_ends(e: Env) -> None:
    e.errors = [CallError("x", "throttled")]
    ts = e.approve()
    e.recv(e.payload(ts))
    e.l.tick()
    e.w.clock.at(60)
    e.l.tick()
    assert e.rec(ts)["status"] == "expired" and len(e.calls) == 1 and MAX_TRIES > 1


@pytest.mark.parametrize("outcome", ["unknown", "rejected"])
def test_unknown_or_rejected_is_never_resent(e: Env, outcome: str) -> None:
    e.errors = [CallError("x", outcome)]
    ts = e.approve()
    e.recv(e.payload(ts))
    e.l.tick()
    e.new()
    e.connect()
    e.w.clock.at(25)
    e.l.tick()
    assert len(e.calls) == 1 and e.rec(ts)["status"] == outcome


def test_restart_resumes_waiting_and_never_resends_sending(e: Env) -> None:
    waiting = e.approve()
    e.recv(e.payload(waiting))
    e.new()
    e.connect()
    assert len(e.calls) == 1 and e.rec(waiting)["status"] == "answered"

    class Killed(BaseException):
        pass

    def die(payload):
        raise Killed()

    ts = e.approve(19)
    e.l.d.invoke = die
    e.recv(e.payload(ts, "Ev09"))
    with pytest.raises(Killed):
        e.l.tick()
    assert e.rec(ts)["status"] == "sending"
    e.new()
    e.connect()
    assert e.rec(ts)["status"] == "unknown" and len(e.calls) == 1


def test_message_not_visible_yet(e: Env) -> None:
    ts = e.approve()
    hidden = e.w.slack.msgs.pop(ts)
    e.recv(e.payload(ts))
    e.l.tick()
    assert e.calls == []
    e.w.slack.msgs[ts] = hidden
    e.w.clock.at(18)
    e.l.tick()
    assert len(e.calls) == 1


def test_two_listeners_forward_once(e: Env) -> None:
    ts = e.approve()
    e.recv(e.payload(ts))
    first = e.l
    second = e.new()
    second.d.due[ts] = e.w.clock()
    gate = threading.Barrier(2)
    ths = [threading.Thread(target=lambda d=d: (gate.wait(), d.run_due())) for d in (first.d, second.d)]
    [t.start() for t in ths]
    [t.join() for t in ths]
    assert len(e.calls) == 1


def test_settings_and_secret_format() -> None:
    env = {"IO_BUCKET": "io-evidence", "IO_SLACK_CHANNEL": "C0INCIDENT", "IO_LISTENER_SLACK_SECRET": "incidentops/dev/listener",
           "IO_APPROVER_FUNCTION": "incidentops-approval-executor", "AWS_REGION": "ap-northeast-2"}
    assert main_mod.settings(env)["IO_BUCKET"] == "io-evidence"
    with pytest.raises(ConfigError):
        main_mod.settings({**env, "IO_APPROVER_FUNCTION": ""})

    class SM:
        def __init__(self, s):
            self.s = s

        def get_secret_value(self, SecretId):
            return {"SecretString": self.s}

    assert main_mod.slack_tokens(SM('{"token":"%s","app_token":"%s"}' % (BOT, APP)), "x") == (BOT, APP)
    for bad in ("", "[]", '{"token":"%s"}' % BOT, '{"token":"abc","app_token":"%s"}' % APP):
        with pytest.raises(ConfigError) as err:
            main_mod.slack_tokens(SM(bad), "x")
        assert "abc" not in str(err.value) and "xox" not in str(err.value)
