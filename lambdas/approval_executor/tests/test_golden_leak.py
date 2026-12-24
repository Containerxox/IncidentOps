"""상태 형식 호환(golden·Go 왕복용 파일)과 민감정보 누출 점검."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from approver import mask
from fakes import STATE_KEY, World, golden

OUT = Path(__file__).resolve().parent / ".out"
SECRETS = ("xoxb-", "ghs_", "ghp_", "k8s-aws-v1.", "PRIVATE KEY", "123456789012", "AKIA")


def test_full_flow_keeps_go_fields_and_types() -> None:
    w = World()
    root = w.registered()
    w.approve(root, 20)
    assert w.execute(root, at=21)["result"] == "executed"
    st = w.state()
    assert set(golden("state_v1_full.json")) <= set(st)  # Go 가 아는 필드가 모두 있다
    th, rep, la = st["thread"], st["report"], st["last_action"]
    assert set(th) <= {"owner", "status", "channel", "ts", "claimed_at", "posted_at", "error"}
    assert set(rep) <= {"status", "request_id", "requested_at", "occurrence", "message_ts", "bound_at"}
    assert set(la) == {"action_id", "kind", "status", "executed_at", "occurrence", "pod_uid"}  # 빈 값은 생략(Go omitempty)
    assert isinstance(la["occurrence"], int) and all(isinstance(v, str) for k, v in la.items() if k != "occurrence")
    OUT.mkdir(exist_ok=True)
    (OUT / "l5_written.json").write_text(json.dumps(st, ensure_ascii=False, indent=2), encoding="utf-8")
    # 등록 직후(pending_action 이 있는 상태)도 Go 왕복 대상으로 남긴다
    w2 = World()
    w2.registered()
    pa = w2.state()["pending_action"]
    assert set(pa) == {"action_id", "kind", "message_ts", "registered_at", "occurrence", "target"}
    assert all(isinstance(v, str) for v in pa["target"].values())
    (OUT / "l5_registered.json").write_text(json.dumps(w2.state(), ensure_ascii=False, indent=2), encoding="utf-8")


def test_mask_matches_l4_rules() -> None:
    src = Path(__file__).resolve().parents[2] / "event_handler" / "ioevent" / "mask.py"
    mine = Path(mask.__file__)
    strip = lambda p: [ln for ln in p.read_text(encoding="utf-8").splitlines()[1:]]  # noqa: E731 - 첫 줄(설명)만 다르다
    assert strip(src) == strip(mine)


def test_no_secret_in_logs_store_posts_or_results(caplog) -> None:
    caplog.set_level(logging.INFO, logger="approver")
    w = World()
    root = w.registered()
    w.slack.add(19, "token=xoxb-999-888 AKIAABCDEFGHIJKLMNOP", user="U0APPROVER", thread_ts=root)
    w.approve(root, 20)
    r2 = w.execute(root, at=21)
    w.slack.fail_read = True
    r3 = w.execute(root, at=22)  # 오류 경로
    blobs = [caplog.text, w.slack.texts(), json.dumps([r2, r3], ensure_ascii=False)]
    blobs += [v[0].decode("utf-8") for k, v in w.store.objs.items() if k != STATE_KEY]
    for b in blobs:
        for s in ("xoxb-", "AKIA", "k8s-aws-v1.", "PRIVATE KEY"):
            assert s not in b, (s, b[:200])
