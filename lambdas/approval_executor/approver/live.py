"""L4(승인 요청)와 L5(실행)가 같이 쓰는 실제 상태 확인과 스레드 색인. 읽기만 한다(색인 쓰기 제외)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from . import actions, rules
from .state import obj


def index_key(channel: str, ts: str) -> str:
    return f"actions/threads/{channel}_{ts}.json"


def index_body(channel: str, ts: str, inc: str, state_key: str, created_at: str) -> bytes:
    body = {"incident_id": inc, "state_key": state_key, "channel": channel, "thread_ts": ts, "created_at": created_at}
    return (json.dumps(body, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def verify_pod(kube: Any, st: dict[str, Any], act: actions.Action, now: datetime) -> tuple[list[str], list[str], dict[str, Any]]:
    """알림이 지금도 firing 이고, 실제 Pod 가 삭제 조건을 만족하는가."""
    key = obj(st, "key")
    firing, why = rules.alert_firing(kube.alerts(
        {"incidentops": "true", "fault_class": str(key.get("fault_class")), "namespace": str(key.get("namespace")),
         "workload": str(key.get("workload"))}), st)
    problems = [] if firing else ["R2-3: " + why]
    pod = kube.get_pod(act.target["pod"])
    rs = dep = None
    pods: list[dict[str, Any]] = []
    if pod is not None:
        ref = rules.controller_ref(pod)
        if ref and ref.get("kind") == "ReplicaSet" and ref.get("name"):
            rs = kube.get_replicaset(str(ref["name"]))
            dref = rules.controller_ref(rs)
            if dref and dref.get("kind") == "Deployment" and dref.get("name"):
                dep = kube.get_deployment(str(dref["name"]))
        pods = kube.list_pods()
    p, warnings, info = rules.pod_problems(pod, rs, dep, act.target, key, pods, now)
    if dep is not None:
        info = {**info, "desired": (dep.get("spec") or {}).get("replicas")}  # 표시·감사용(조건 판단에 쓰지 않는다)
    return problems + p, warnings, info
