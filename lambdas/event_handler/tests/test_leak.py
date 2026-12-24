"""민감정보가 L4 의 모든 출구(S3 기록, Slack, 로그)로 나가지 않는지 확인한다."""

from __future__ import annotations

import logging

from conftest import Env
from fakes import FakeJournal, STATE_KEY, event, incident_state, summary_pages

ACCT = "1234" + "5678" + "9012"
SECRETS = ["hunter2!", "AKIA" + "ABCDEFGHIJKLMNOP", "xox" + "b-1111-2222-abcd", ACCT, "admin.user@example.com",
           "S3cret", "9f8e7d6c5b4a"]
DIRTY = ("## 요약\nINC-001 OOM\n" + '{"password": "hunter2!"} key AKIA' + "ABCDEFGHIJKLMNOP " + "xox" + "b-1111-2222-abcd "
         + "arn:aws:iam::" + ACCT + ":role/x admin=admin.user@example.com postgresql://u:S3cret@db/x X-Device-Key: 9f8e7d6c5b4a")


def outputs(env: Env, caplog) -> str:
    parts = [v[0].decode("utf-8", "replace") for v in env.store.objs.values()]
    parts += env.slack.texts + [str(c[:3]) for c in env.proposer.calls] + [r.getMessage() for r in caplog.records]
    return "\n".join(parts)


def test_no_secret_leaves_l4_linked(env: Env, caplog):
    caplog.set_level(logging.DEBUG)
    env.journal = FakeJournal(summary_pages(content=DIRTY))
    env.proc().handle(event("COMPLETED"))
    out = outputs(env, caplog)
    for s in SECRETS:
        assert s not in out, s


def test_no_secret_leaves_l4_unmatched(env: Env, caplog):
    caplog.set_level(logging.DEBUG)
    env.store.seed(STATE_KEY, incident_state(webhook_response_id=None))
    env.journal = FakeJournal(summary_pages(content=DIRTY))
    env.proc().handle(event("COMPLETED"))
    assert env.slack.texts
    out = outputs(env, caplog)
    for s in SECRETS:
        assert s not in out, s
