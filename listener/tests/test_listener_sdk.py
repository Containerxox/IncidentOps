"""공식 slack_sdk 로 로컬 가짜 Slack 에 실제 접속: 이벤트 -> ACK -> L5 실행, 끊김 뒤 재연결, 설정 오류 중단, 토큰 비노출."""

from __future__ import annotations

import json
import threading

import pytest

from test_listener import APP, BOT, PHRASE, TICKET, Env  # test_listener 가 import 경로를 잡는다

import fake_slack
from fake_slack import wait
from iolistener import __main__ as main_mod
from iolistener.dispatch import Dispatcher
from iolistener.link import ConfigError, SocketLink

from fakes import CH


@pytest.fixture
def live():
    s = fake_slack.Slack()
    e = Env()
    e.stop, e.err = threading.Event(), []
    out = lambda **k: e.out.append(k)  # noqa: E731

    def make():
        e.disp = Dispatcher(e.w.store, e.w.slack, e.invoke, CH, out, now=e.w.clock)
        return e.disp, (BOT, APP)

    def go():
        try:
            main_mod.serve(make, e.stop, lambda t, l: SocketLink(t, l, base_url=s.base, ping=0.5), out)
        except BaseException as x:  # noqa: BLE001
            e.err.append(x)

    e.th = threading.Thread(target=go, daemon=True)
    yield e, s
    e.stop.set()
    if e.th.ident:
        e.th.join(20)
    s.close()
    assert not e.th.is_alive()


def connected(e, s, n=1):
    assert wait(lambda: len([x for x in e.out if x.get("result") in ("connected", "reconnected")]) >= n, 30), (e.out, e.err)


def test_event_is_acked_and_executed_then_reconnects(live):
    e, s = live
    e.th.start()
    connected(e, s)
    ts = e.approve()
    s.event(e.payload(ts), "env-1")
    assert wait(lambda: s.cur.acks and e.w.kube.deletes, 10), (e.out, e.err)
    s.cut()
    connected(e, s, 2)
    wait(lambda: False, 0.5)
    assert len(e.calls) == 1 and not e.err and s.opens[0][2] == "Bearer " + APP
    blob = json.dumps(e.out, ensure_ascii=False) + "".join(v[0].decode() for k, v in e.w.store.objs.items() if k.startswith("actions/listener/"))
    assert APP not in blob and BOT not in blob and TICKET not in blob and PHRASE not in blob


def test_config_error_stops(live):
    e, s = live
    s.always = "invalid_auth"
    e.th.start()
    e.th.join(10)
    assert len(s.opens) == 1 and isinstance(e.err[0], ConfigError) and "invalid_auth" in str(e.err[0])
    assert e.calls == []
