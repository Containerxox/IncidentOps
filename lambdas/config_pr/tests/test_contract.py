"""Collector 가 실제로 쓰는 경로·형식을 L6 가 읽는가, Lambda 진입점이 두 요청을 나누는가.

testdata/collector_config_history.json 은 Go 시험(IO_TEST_WRITE_HISTORY)이 만든 Collector 의 출력이다.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import handler
from approver import directive
from iopr import metrics
from prfakes import MI, NOW, history
from test_propose import Env

ROOT = Path(__file__).resolve().parents[3]
GOLDEN = (Path(__file__).parent / "testdata" / "collector_config_history.json").read_text(encoding="utf-8")


def test_evidence_path_matches_collector():
    go = (ROOT / "collector/internal/pipeline/pipeline.go").read_text(encoding="utf-8")
    assert 'st.Prefix+"evidence/"+name+".json"' in go
    assert '"evidence/config_history.json"' in (ROOT / "lambdas/config_pr/iopr/propose.py").read_text(encoding="utf-8")
    assert re.search(r'r\.set\("config_history"', (ROOT / "collector/internal/evidence/config_history.go").read_text(encoding="utf-8"))


def test_collector_output_is_readable():
    got = json.loads(GOLDEN)
    assert not directive.scan({"config_history.json": GOLDEN}, evidence=True)  # 질의문이 지시문으로 걸리지 않는다
    assert set(got["series"]) == set(history()["series"]) and got["step_seconds"] == 300 and got["complete"] is True
    v = metrics.judge(got, "app", 32 * MI, 128 * MI, NOW.timestamp(), 1800, 1.2)
    assert not any("이력을 확인할 수 없다" in p for p in v.problems), v.problems


def test_propose_with_collector_fields():
    real = json.loads(GOLDEN)
    assert Env(hist={**real, **history()} | {"queries": real["queries"]}).propose()["result"] == "opened"


def test_handler_routes(monkeypatch):
    seen = []

    class Fake:
        def __init__(self, cfg, deps):
            pass

        def run(self, *args):
            seen.append(args)
            return {}

    monkeypatch.setattr(handler, "build", lambda context: (None, None))
    monkeypatch.setattr(handler, "Proposer", Fake)
    monkeypatch.setattr(handler, "Watcher", Fake)
    handler.lambda_handler({"action": "watch"}, None)
    handler.lambda_handler({"incident_id": "INC-001"}, None)
    handler.lambda_handler("x", None)
    assert seen == [(), ({"incident_id": "INC-001"},), ({},)]
