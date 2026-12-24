"""L6 추적: 병합, 닫힘, 낡음, 사람 수정, 검사 실패, 복구 판정 보관."""

from __future__ import annotations

import pytest

from prfakes import BOT, INC, PATH, PREFIX, SKEY, manifest, state
from test_propose import Env


def opened():
    e = Env()
    assert e.propose()["result"] == "opened"
    e.gh.checks[e.gh.pulls[1]["head"]] = "success"
    return e


def lock_released(e):
    return e.store.json(e.record()["lock"]).get("released") is True


def test_nothing_changes():
    e = opened()
    e.watch()
    e.watch()
    assert e.notices() == ["config_pr_opened"] and e.record()["status"] == "open" and not lock_released(e)


def test_main_value_changed_closes_pr():
    e = opened()
    e.gh.push({PATH: manifest("64Mi")}, "human")
    e.watch()
    e.watch()
    assert e.gh.pulls[1]["state"] == "closed" and e.gh.pulls[1]["comments"] and e.record()["status"] == "stale"
    assert e.notices() == ["config_pr_opened", "config_pr_stale"] and lock_released(e) and "last_action" not in e.state()


def test_unrelated_main_change_keeps_pr():
    e = opened()
    e.gh.push({"kustomization.yaml": "tag"}, "ci")
    e.watch()
    assert e.gh.pulls[1]["state"] == "open"


def test_operator_edit_is_reported_once_and_update_branch_is_not():
    e = opened()
    branch = e.gh.pulls[1]["branch"]
    s = e.gh.commit_on(branch, "operator", parents=2)  # Update branch
    e.gh.checks[s] = "success"
    e.watch()
    assert "config_pr_modified" not in e.notices()
    s = e.gh.commit_on(branch, "operator", text=manifest("512Mi"))
    e.gh.checks[s] = "failure"
    e.watch()
    e.watch()
    assert e.notices() == ["config_pr_opened", "config_pr_modified", "config_pr_check_failed"]
    assert {"modified", "check_failed"} <= set(e.store.kinds())


def test_closed_without_merge_is_rejection():
    e = opened()
    e.gh.pulls[1]["state"] = "closed"
    e.watch()
    assert e.notices()[-1] == "config_pr_closed" and lock_released(e) and e.propose() == {"result": "duplicate"}


def test_reminder_once():
    e = opened()
    e.clock.advance(hours=25)
    e.watch()
    e.watch()
    assert e.notices().count("config_pr_reminder") == 1


def test_merge_sets_last_action_then_records_recovery():
    e = opened()
    sha = e.gh.merge(1)
    e.watch()
    st, rec = e.state(), e.record()
    la = st["last_action"]
    assert (la["kind"], la["status"], la["merge_sha"], la["argo_app"], la["occurrence"]) == ("pr_merge", "executed", sha, "io-lab", 0)
    assert la["action_id"] == rec["action_id"] and st["config_pr"]["status"] == "merged"
    assert rec["merged_by"] == "operator" and not rec["merged_with_failed_check"] and not rec["value_mismatch"] and not rec["modified"]
    assert e.notices()[-1] == "config_pr_merged" and not lock_released(e)
    e.watch()
    assert e.record()["status"] == "merged"  # 복구 판정을 기다린다
    st["recovery_check"] = {"action_id": la["action_id"], "status": "resolved", "applied_at": "2026-12-24T12:05:00Z",
                            "observed": {"ready": 1, "memory_limit": "128Mi", "argo_revision": sha}}
    e.store.seed(SKEY, st)
    e.watch()
    assert e.record()["status"] == "done" and e.record()["recovery"]["status"] == "resolved" and lock_released(e)
    ev = [x for x in e.store.events() if x["kind"] == "recovery"][0]
    assert ev["before"]["memory_limit"] == "32Mi" and ev["after"]["observed"]["argo_revision"] == sha


@pytest.mark.parametrize("conclusion", ["failure", None])
def test_merged_with_failed_or_missing_check_is_flagged(conclusion):
    e = opened()
    head = e.gh.pulls[1]["head"]
    e.gh.checks.pop(head)
    if conclusion:
        e.gh.checks[head] = conclusion
    e.gh.merge(1)
    e.watch()
    assert e.record()["merged_with_failed_check"] is True
    assert "pr-check" in [n for n in e.state()["pending_notices"] if n["kind"] == "config_pr_merged"][0]["detail"]


def test_merged_value_differs():
    e = opened()
    e.gh.commit_on(e.gh.pulls[1]["branch"], "operator", text=manifest("256Mi"))
    e.gh.merge(1)
    e.watch()
    r = e.record()
    assert r["value_mismatch"] and r["modified"] and r["merged_value"] == "256Mi"


def test_no_recovery_verdict_times_out():
    e = opened()
    e.gh.merge(1)
    e.watch()
    e.clock.advance(hours=3)
    e.watch()
    assert "recovery_unknown" in e.store.kinds() and lock_released(e)


def test_incident_replaced_before_merge():
    e = opened()
    e.store.seed(SKEY, state(incident_id="INC-009"))
    e.gh.merge(1)
    e.watch()
    assert "incident_replaced" in e.store.kinds() and lock_released(e) and "last_action" not in e.state()


def test_incident_replaced_after_merge_reads_saved_record():
    e = opened()
    e.gh.merge(1)
    e.watch()
    aid = e.record()["action_id"]
    e.store.seed(SKEY, state(incident_id="INC-009"))
    e.store.seed(PREFIX + f"recovery/{aid}.json", {"status": "persist", "detail": "x"})
    e.watch()
    assert e.record()["recovery"]["status"] == "persist"


def test_github_outage_changes_nothing():
    e = opened()
    e.gh.fail["GET /pulls/1"] = "uncertain"
    assert e.watch()["errors"] == 1 and e.record()["status"] == "open" and e.notices() == ["config_pr_opened"]
