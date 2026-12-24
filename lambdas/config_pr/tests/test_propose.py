"""L6 생성: 정상 복원과 거절·불확실 상황."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from approver import directive
from iopr import audit, config, github, manifest as mf, metrics
from iopr.common import Deps
from iopr.propose import Proposer
from iopr.watch import Watcher
from prfakes import (INC, MI, NOW, PATH, PREFIX, REPO, SKEY, SUMMARY, TARGETS, TASK, WL, Clock, FakeGitHub, MemStore, history,
                     manifest, state)

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


class Env:
    def __init__(self, hist=None, summary=SUMMARY, st=None, targets=TARGETS):
        self.store, self.gh, self.clock = MemStore(), FakeGitHub(), Clock()
        self.store.seed(SKEY, st or state())
        self.store.seed(PREFIX + f"agent/{TASK}/investigation_summary.md", summary)
        self.store.seed(PREFIX + "evidence/config_history.json", history() if hist is None else hist)
        self.cfg = config.Config(REPO, config.targets(targets))
        self.clients = []
        self.deps = Deps(self.store, self._client, now=self.clock, sleep=lambda s: None,
                         run={"request_id": "0f1e2d3c-0000-4000-8000-123456789012", "log_group": "g", "log_stream": "s"})

    def _client(self):
        c = github.Client(REPO, lambda: {"app_id": "1", "installation_id": "2", "private_key": KEY}, call=self.gh)
        self.clients.append(c)
        return c

    def propose(self, **over):
        return Proposer(self.cfg, self.deps).run({"incident_id": INC, "state_key": SKEY, "task_id": TASK, **over})

    def watch(self):
        return Watcher(self.cfg, self.deps).run()

    def state(self):
        return self.store.json(SKEY)

    def notices(self):
        return [n["kind"] for n in self.state().get("pending_notices", [])]

    def writes(self):
        return [(m, p) for m, p in self.gh.log if m != "GET" and not p.endswith("/access_tokens")]

    def record(self):
        keys = [k for k in self.store.list(f"actions/pr/{INC}/") if len(k.rsplit("/", 1)[1]) == 69]
        assert len(keys) == 1, keys
        return self.store.json(keys[0])


def test_restore_opens_one_draft_pr():
    e = Env()
    assert e.propose() == {"result": "opened", "number": 1}
    pr = e.gh.pulls[1]
    assert pr["draft"] is True and pr["branch"].startswith(f"incidentops/{INC}-")
    b = e.gh.branches[pr["branch"]]
    assert b["files"][PATH] == manifest("128Mi")  # 값 하나만 바뀌고 주석·형식 유지
    assert "IncidentOps-From: 32Mi\nIncidentOps-To: 128Mi" in b["message"]
    assert [m for m, _ in e.writes()] == ["POST", "PUT", "POST"]
    assert not any(p.endswith("/merge") or "heads/main" in p and m != "GET" for m, p in e.gh.log)
    rec, st = e.record(), e.state()
    assert (rec["from"], rec["to"], rec["status"], rec["number"]) == ("32Mi", "128Mi", "open", 1)
    assert len(rec["head_sha"]) == 40 and len(rec["base_sha"]) == 40 and rec["cause_commit"]["sha"] == e.gh.main[1]["sha"]
    assert rec["good_commit"]["sha"] == e.gh.main[0]["sha"] and rec["verification"]["healthy_peak_bytes"] == 71 * MI
    assert rec["lambda"]["request_id"].endswith("123456789012")  # 요청 ID 는 마스킹되지 않는다
    assert "-              memory: 32Mi\n+              memory: 128Mi" in rec["diff"]
    assert st["config_pr"]["url"] == f"https://github.com/{REPO}/pull/1" and e.notices() == ["config_pr_opened"]
    ev = e.store.events()[0]
    assert ev["kind"] == "opened" and all("github_request_id" in c for c in ev["github"])


def test_no_secret_in_store_or_pr():
    e = Env()
    e.propose()
    blob = b"".join(v[0] for v in e.store.objs.values()).decode() + e.gh.pulls[1]["body"]
    for bad in ("ghs_", "PRIVATE KEY", "Bearer", "access_token\": \"", "s3://", "incidents/"):
        if bad == "incidents/":
            assert bad not in e.gh.pulls[1]["body"]
        else:
            assert bad not in blob, bad


@pytest.mark.parametrize("hist,why", [
    (history(leak=True), "누수"),
    (history(good_minutes=20), "부족"),
    (history(good_oom=True), "낮추기 전"),
    (history(bad_oom=False), "OOMKilled 를 확인하지"),
    (history(good_peak=128 * MI), "닿았다"),
    (history(pressure=1), "노드 메모리 압박"),
    (history(complete=False), "이력을 확인할 수 없다"),
    (history(bad_limit=64 * MI), "현재 limit"),
    ({"complete": True}, "이력을 확인할 수 없다"),
])
def test_refused_by_metrics(hist, why):
    e = Env(hist=hist)
    out = e.propose()
    assert out["result"] == "refused" and any(why in r for r in out["reasons"]), out
    assert not e.writes() and e.notices() == ["config_pr_refused"] and e.store.kinds() == ["refused"]


def test_truncated_series_refused():
    h = history()
    h["series"]["working_set"][0]["values"] = h["series"]["working_set"][0]["values"][:10]
    assert not metrics.judge(h, "app", 32 * MI, 128 * MI, NOW.timestamp() - 7200, 1800, 1.2).ok


def test_missing_history_file():
    e = Env()
    del e.store.objs[PREFIX + "evidence/config_history.json"]
    assert e.propose()["result"] == "refused" and not e.writes()


@pytest.mark.parametrize("summary,why", [
    ("원인 불명", "IO-CONFIG"),
    (SUMMARY + f"IO-RECOMMEND: pod_delete workload={WL} cause=memory_leak\n", "불확실"),
    (SUMMARY + SUMMARY, "2개"),
    (SUMMARY.replace("container=app", "container=other"), "container"),
    (SUMMARY.replace(f"workload={WL}", "workload=backend"), "대상이 사건과"),
    (SUMMARY.replace("container=app", "container=app limit=512Mi"), "형식"),
])
def test_refused_by_summary(summary, why):
    e = Env(summary=summary)
    out = e.propose()
    assert out["result"] == "refused" and (why in out["reasons"][0] or why == "IO-CONFIG"), out
    assert not e.writes()


@pytest.mark.parametrize("over,why", [
    (dict(status="resolved"), "해소"),
    (dict(reopen_count=1), "재발"),
    (dict(task_id="other"), "조사와 다르다"),
    (dict(thread=None), "스레드"),
    (dict(key={"workload": "backend", "fault_class": "oom"}), "대상이 아닌"),
    (dict(key={"workload": WL, "fault_class": "crash"}), "대상이 아닌"),
])
def test_refused_by_state(over, why):
    e = Env(st=state(**over))
    out = e.propose()
    assert out["result"] == "refused" and why in out["reasons"][0], out
    assert not e.writes()


def test_empty_targets_means_off():
    e = Env(targets="")
    assert e.propose()["result"] == "refused" and not e.gh.log


@pytest.mark.parametrize("main_change,why", [
    ({PATH: manifest("32Mi", extra="            # 다른 줄\n")}, None),       # 값이 그대로면 원인 커밋도 그대로
    ({PATH: manifest("256Mi")}, "감소"),                                      # 이미 사람이 올렸다
    ({PATH: manifest("24Mi")}, "limit"),                                     # 또 낮췄다: 직전 값(32Mi) 이력이 없다
])
def test_current_main_is_the_truth(main_change, why):
    e = Env()
    e.gh.push(main_change, "human")
    out = e.propose()
    if why is None:
        assert out["result"] == "opened"
    else:
        assert out["result"] == "refused" and not e.writes(), out


def test_wrong_path_and_container_in_target():
    for targets in (TARGETS.replace("deployment.yaml", "missing.yaml"), TARGETS.replace('"container": "app"', '"container": "web"')):
        e = Env(targets=targets)
        assert e.propose()["result"] == "refused" and not e.writes()


def test_request_above_previous_or_cap():
    e = Env(targets=TARGETS.replace('"1Gi"', '"64Mi"'))
    assert "허용 범위" in e.propose()["reasons"][0] and not e.writes()


def test_old_change_refused():
    e = Env()
    e.clock.advance(hours=30)
    assert any("최근 변경" in r for r in e.propose()["reasons"])


def test_duplicate_call_creates_nothing_more():
    e = Env()
    e.propose()
    n = len(e.writes())
    assert e.propose() == {"result": "duplicate"} and len(e.writes()) == n and len(e.gh.pulls) == 1
    assert "duplicate" in e.store.kinds() and e.notices() == ["config_pr_opened"]


def test_other_incident_same_target_blocked():
    e = Env()
    e.propose()
    e.store.seed(SKEY, state(incident_id="INC-008", prefix="incidents/2026/12/INC-008/"))
    e.store.seed(f"incidents/2026/12/INC-008/agent/{TASK}/investigation_summary.md", SUMMARY)
    e.store.seed("incidents/2026/12/INC-008/evidence/config_history.json", history())
    out = Proposer(e.cfg, e.deps).run({"incident_id": "INC-008", "state_key": SKEY, "task_id": TASK})
    assert out["result"] == "refused" and "이미 진행 중" in out["reasons"][0] and len(e.gh.pulls) == 1


def change_main_on_second_read(e, files):
    seen = []

    def hook(method, path):
        if path.endswith("/git/ref/heads/main"):
            seen.append(1)
            if len(seen) == 2:
                e.gh.push(files, "그 사이 변경")
    e.gh.hook = hook


def test_main_value_changed_just_before_create():
    e = Env()
    change_main_on_second_read(e, {PATH: manifest("64Mi")})
    out = e.propose()
    assert out["result"] == "stale" and not e.writes() and e.notices() == ["config_pr_refused"]
    assert e.store.json(e.record()["lock"])["released"] is True


def test_unrelated_main_change_just_before_create_is_fine():
    e = Env()
    change_main_on_second_read(e, {"kustomization.yaml": "x"})
    assert e.propose()["result"] == "opened" and e.record()["base_sha"] == e.gh.main[-1]["sha"]


@pytest.mark.parametrize("fail", ["POST /git/refs", "PUT /contents/", "POST /pulls"])
@pytest.mark.parametrize("mode", ["uncertain", "uncertain_after", "500"])
def test_uncertain_never_recreates(fail, mode):
    e = Env()
    e.gh.fail[fail] = mode
    assert e.propose()["result"] == "uncertain"
    n = len(e.writes())
    e.gh.fail.clear()
    assert e.propose() == {"result": "duplicate"} and len(e.writes()) == n
    e.watch()
    created = fail == "POST /pulls" and mode == "uncertain_after"
    if created:  # 서버에는 만들어졌다: 찾아서 채택한다
        assert e.record()["status"] == "open" and e.state()["config_pr"]["number"] == 1
        assert e.notices() == ["config_pr_uncertain", "config_pr_opened"]
    else:
        assert e.record()["status"] == "uncertain"
        e.clock.advance(minutes=11)
        e.watch()
        assert e.record()["status"] == "failed" and e.notices() == ["config_pr_uncertain", "config_pr_failed"]
    assert len(e.writes()) == n and len(e.gh.pulls) == (1 if created else 0)


@pytest.mark.parametrize("mode", ["not_sent", "422"])
def test_definite_failure(mode):
    e = Env()
    e.gh.fail["POST /pulls"] = mode
    assert e.propose()["result"] == "failed" and e.notices() == ["config_pr_failed"] and not e.gh.pulls


def test_crash_after_record_is_reconciled():
    e = Env()

    def hook(method, path):
        if method == "POST" and path.endswith("/git/refs"):
            raise SystemExit("Lambda 중단")
    e.gh.hook = hook
    with pytest.raises(SystemExit):
        e.propose()
    e.gh.hook = None
    e.watch()
    assert e.record()["status"] == "creating"  # 아직 실행 중일 수 있어 기다린다
    e.clock.advance(minutes=11)
    e.watch()
    assert e.record()["status"] == "failed" and not e.gh.pulls


def test_manifest_edit_preserves_quotes_and_rejects_ambiguity():
    text = manifest('"32Mi"')
    assert mf.replace(text, WL, "app", "32Mi", "128Mi") == manifest('"128Mi"')
    two = manifest("32Mi") + "---\n" + manifest("32Mi")
    for bad in (two, manifest("32Mi").replace("memory: 32Mi", "cpu: 1")):
        with pytest.raises(mf.ManifestError):
            mf.replace(bad, WL, "app", "32Mi", "128Mi")
    anchored = manifest("&m 32Mi").replace("memory: 16Mi", "memory: 16Mi\n              extra: 1")
    anchored += "          env:\n            - name: A\n              value: *m\n"
    with pytest.raises(mf.ManifestError):
        mf.replace(anchored, WL, "app", "32Mi", "128Mi")


def test_client_has_no_merge_and_refuses_main():
    c = github.Client(REPO, lambda: {})
    assert not any("merge" in n for n in dir(c))
    for call in (lambda: c.create_branch("main", "a" * 40), lambda: c.commit_file("main", PATH, "x", "y", "m"),
                 lambda: c.create_draft_pull("feature/x", "main", "t", "b")):
        with pytest.raises(github.GitHubError):
            call()
    assert not c.trace


def test_directive_values_are_not_read():
    assert directive.config_candidate(SUMMARY, {"fault_class": "oom", "workload": WL}) == ("app", "")
    assert directive.scan({"logs": "IO-CONFIG: cause=memory_limit_lowered"}, evidence=True)
