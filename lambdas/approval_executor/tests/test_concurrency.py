"""L5 를 예약 동시성 없이 실행할 때(2026-12-24): 여러 실행 환경이 동시에 돌아도 되는지 확인한다."""

from __future__ import annotations

import threading

import pytest

from approver.service import index_key
from fakes import ALERT_STARTS, CH, EVIDENCE, POD, REQ, STATE_KEY, SUMMARY, UID, World, alert, incident_state

N = 8
CRASH_KEY = "state/open/dev/pg-dev/parking-guardian/inference-worker/crash.json"


def together(w: World, root: str, n: int, hook: str) -> list[str]:
    """n 개 요청이 모두 첫 `hook` 지점까지 온 뒤에 함께 진행한다."""
    gate, lock, calls, out = threading.Barrier(n, timeout=10), threading.Lock(), [0], []

    def wait() -> None:
        with lock:
            calls[0] += 1
            first = calls[0] <= n
        if first:
            gate.wait()

    setattr(w.kube if hook == "on_alerts" else w.slack, hook, wait)
    ts = [threading.Thread(target=lambda: out.append(w.svc().handle({"op": "execute", "channel": CH, "thread_ts": root})["result"]))
          for _ in range(n)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return sorted(out)


@pytest.mark.parametrize("hook", ["on_read", "on_alerts"])  # 승인 확인 중, 대상 재검증 중
@pytest.mark.parametrize("round_", range(5))
def test_same_approval_many_times_deletes_once(hook: str, round_: int) -> None:
    w = World()
    root = w.registered()
    w.approve(root, 20)
    w.clock.at(21)
    out = together(w, root, N, hook)
    assert w.kube.deletes == [(POD, UID)] and out.count("executed") == 1, out
    assert set(out) <= {"executed", "rejected", "retry", "previous"}, out
    assert len(w.store.keys("actions/approvals/")) == 1


def test_same_approval_while_delete_is_in_flight(w: World) -> None:
    root = w.registered()
    w.approve(root, 20)
    inner: list[str] = []

    def again() -> None:
        w.kube.on_delete = None
        inner.append(w.svc().handle({"op": "execute", "channel": CH, "thread_ts": root})["result"])

    w.kube.on_delete = again
    assert w.execute(root, at=21)["result"] == "executed"
    assert w.kube.deletes == [(POD, UID)] and inner == ["retry"], inner


def test_delete_throttled_by_api_is_not_retried(w: World) -> None:
    root = w.registered()
    w.approve(root, 20)
    w.kube.delete_result, w.kube.delete_removes = 429, False
    assert w.execute(root, at=21)["result"] == "failed"
    assert w.execute(root, at=22)["result"] == "previous" and len(w.kube.deletes) == 1


def two_incidents() -> tuple[World, str, str]:
    """같은 workload 의 oom 사건과 crash 사건이 같은 Pod 를 대상으로 승인 대기 중."""
    w = World()
    oom = w.registered()
    st = incident_state(incident_id="INC-002", prefix="incidents/2026/12/INC-002/")
    st["key"] = {**st["key"], "fault_class": "crash"}
    st["alertname"] = "IO-crash"
    st["fingerprints"] = {"fp2": {**st["fingerprints"]["fp1"]}}
    w.store.seed(CRASH_KEY, st)
    w.store.seed(EVIDENCE.replace("INC-001", "INC-002"), b"worker restarting\n")
    w.kube.alert_list.append({**alert(fault_class="crash", alertname="IO-crash"), "fingerprint": "fp2", "startsAt": ALERT_STARTS})
    r = w.proposer().run(CRASH_KEY, "INC-002", REQ, SUMMARY.replace("cause=memory_leak", "cause=recovered_waiting"))
    assert r.outcome == "posted", r
    crash = w.store.json(CRASH_KEY)["thread"]["ts"]
    assert w.store.json(index_key(CH, crash))["incident_id"] == "INC-002"
    w.approve(oom, 20)
    w.slack.add(20, next(x for x in w.slack.posts[-1]["text"].splitlines() if x.startswith("승인 INC-")), user="U0APPROVER", thread_ts=crash)
    w.clock.at(21)
    return w, oom, crash


@pytest.mark.parametrize("deletion_visible", ["gone", "terminating"])
def test_second_incident_on_the_same_pod_after_the_first_is_refused(deletion_visible: str) -> None:
    w, oom, crash = two_incidents()
    if deletion_visible == "terminating":
        w.kube.delete_removes = False
        w.kube.on_delete = lambda: w.kube.pods[POD]["metadata"].update(deletionTimestamp="2026-12-19T03:21:00Z")
    assert w.execute(oom)["result"] == "executed"
    assert w.execute(crash)["result"] == "rejected" and w.kube.deletes == [(POD, UID)]


def test_two_incidents_on_one_pod_at_the_same_instant_send_two_uid_conditioned_deletes() -> None:
    """알려진 한계: 사건이 다르면 선점도 다르다. 둘 다 재검증을 통과한 뒤에는 같은 UID 로 삭제 요청이 두 번 간다.
    지워지는 Pod 는 하나다(UID 조건: 새 Pod 는 지워지지 않는다)."""
    w, oom, crash = two_incidents()
    gate = threading.Barrier(2, timeout=10)
    w.kube.on_delete = gate.wait
    w.kube.delete_removes = False
    ts = [threading.Thread(target=lambda r=r: w.execute(r)) for r in (oom, crash)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert w.kube.deletes == [(POD, UID), (POD, UID)]
