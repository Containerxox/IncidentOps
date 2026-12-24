from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fakes import AGENT_SPACE, STATE_KEY, FakeJournal, FakeProposer, FakeSlack, MemStore, incident_state, summary_pages  # noqa: E402

from ioevent.config import Config  # noqa: E402
from ioevent.processor import Deps, Processor  # noqa: E402

NOW = datetime(2026, 12, 19, 3, 11, tzinfo=timezone.utc)


def make_cfg(**over) -> Config:
    base = dict(bucket="io-evidence-test", agent_space_id=AGENT_SPACE, slack_channel="C0INCIDENT", slack_token_secret="incidentops/dev/slack-bot")
    base.update(over)
    return Config(**base)


class Env:
    def __init__(self) -> None:
        self.store = MemStore()
        self.journal = FakeJournal(summary_pages())
        self.proposer = FakeProposer(self.store)
        self.slack = FakeSlack()
        self.cfg = make_cfg()

    def proc(self) -> Processor:
        return Processor(self.cfg, Deps(store=self.store, journal=self.journal, proposer=self.proposer, slack=self.slack,
                                        now=lambda: NOW, sleep=lambda s: None))

    def state(self) -> dict:
        return self.store.json(STATE_KEY)


@pytest.fixture
def env() -> Env:
    e = Env()
    e.store.seed(STATE_KEY, incident_state())
    return e
