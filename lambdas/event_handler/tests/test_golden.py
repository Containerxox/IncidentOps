"""Collector 와 같은 상태 JSON 을 읽고 쓰는지: golden 2개로 다른 필드·모르는 필드 보존, Go 구조체 키만 쓰는지 확인."""

from __future__ import annotations

import copy
import json

import pytest

from conftest import Env
from fakes import STATE_KEY, event, golden

L4_TOP = {"task_id", "match_method", "investigation_event", "pending_notices", "report", "event_handler"}
# Go 구조체의 JSON 키(collector/internal/incident/state.go). 중첩 객체에 이 밖의 키를 쓰면 Collector 가 다시 쓸 때 사라진다.
GO_REPORT = {"status", "request_id", "requested_at", "occurrence", "message_ts", "bound_at"}
GO_IE = {"status", "task_id", "at"}
GO_NOTICE = {"id", "kind", "detail", "claimed_at"}


def prepared(name: str):
    st = golden(name)
    st["webhook_response_id"] = "a1b2c3d4-task"
    st["investigation"] = {"status": "sent", "finished_at": "2026-12-19T03:00:30.000Z", "attempts": 1}
    for k in ("task_id", "match_method", "investigation_event", "report"):
        st[k] = None
    st["future_field_from_l5"] = {"keep": ["me", 1]}  # 모르는 필드
    return st


@pytest.mark.parametrize("name", ["state_v1.json", "state_v1_full.json"])
def test_l4_preserves_everything_it_does_not_own(name):
    e = Env()
    before = prepared(name)
    e.store.seed(STATE_KEY, before)
    assert e.proc().handle(event("COMPLETED"))["result"] == "approval_posted"
    after = e.state()
    for k in set(before) | set(after):
        if k in L4_TOP:
            continue
        assert after.get(k) == before.get(k), f"{k} 가 바뀌었다"
    assert list(after)[: len(before)] == list(before)  # 키 순서도 유지(사람이 비교하기 쉽게)
    assert set(after["report"]) <= GO_REPORT
    assert set(after["investigation_event"]) == GO_IE
    for n in after["pending_notices"]:
        assert set(n) <= GO_NOTICE
    # 기존 pending_notices(full golden 의 kiro_failed)는 그대로 남는다
    old_ids = [n["id"] for n in before.get("pending_notices") or []]
    assert [n["id"] for n in after["pending_notices"]][: len(old_ids)] == old_ids


def test_written_state_is_valid_schema_json():
    e = Env()
    e.store.seed(STATE_KEY, prepared("state_v1_full.json"))
    e.proc().handle(event("COMPLETED"))
    raw = e.store.objs[STATE_KEY][0].decode("utf-8")
    st = json.loads(raw)
    assert st["schema"] == 1 and st["report"]["requested_at"].endswith("Z")
    # Go Timestamp 는 "....000Z" 형식 또는 null 만 쓴다
    assert len(st["report"]["requested_at"]) == len("2026-12-19T03:11:00.000Z")


def test_l4_output_for_go_roundtrip(tmp_path):
    """Go 왕복 시험(scratch 사본에서 실행)에 쓸 L4 출력 파일을 만든다."""
    e = Env()
    e.store.seed(STATE_KEY, prepared("state_v1_full.json"))
    e.proc().handle(event("COMPLETED"))
    out = tmp_path / "l4_written.json"
    out.write_bytes(e.store.objs[STATE_KEY][0])
    assert copy.deepcopy(json.loads(out.read_text(encoding="utf-8")))["report"]["status"] == "bound"
