"""Collector 가 조사 전에 저장한 Prometheus 이력(config_history.json)으로 "직전 값이 정상이었는가"를 판정한다.

AI 의 판단을 쓰지 않는다. 확인할 수 없는 것은 모두 거절 사유다(fail closed).
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass, field
from typing import Any

MIN_TREND_SAMPLES = 6


@dataclass
class Verdict:
    problems: list[str] = field(default_factory=list)
    basis: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.problems


def _series(history: dict[str, Any], name: str, container: str) -> dict[str, list[tuple[float, float]]]:
    """pod -> [(시각, 값)]. 잘린 흔적이 있으면 ValueError."""
    q = history["series"][name]
    out: dict[str, list[tuple[float, float]]] = {}
    for s in q:
        m = s.get("metric") or {}
        if m.get("container", container) != container:
            continue
        values = s["values"]
        if s.get("points") != len(values):
            raise ValueError("이력이 잘렸다")
        out[str(m.get("pod", ""))] = [(float(t), float(v)) for t, v in values]
    return out


def judge(history: Any, container: str, bad_bytes: int, good_bytes: int, cause_time: float,
          healthy_seconds: int, leak_ratio: float) -> Verdict:
    v = Verdict()
    try:
        step = float(history["step_seconds"])
        if history.get("complete") is not True or step <= 0:
            raise ValueError("이력이 완전하지 않다")
        limit = _series(history, "limit", container)
        ws = _series(history, "working_set", container)
        oom = _series(history, "oom", container)
        pressure = [float(x[1]) for s in history["series"]["node_memory_pressure"] for x in s["values"]]
    except (KeyError, TypeError, ValueError, IndexError, AttributeError) as e:
        v.problems.append(f"메트릭 이력을 확인할 수 없다({type(e).__name__})")
        return v
    if not pressure:
        v.problems.append("노드 메모리 압박 여부를 확인할 수 없다")
    elif max(pressure) > 0:
        v.problems.append("같은 기간에 노드 메모리 압박이 있었다")

    pod_limit: dict[str, float] = {}
    for pod, points in limit.items():
        values = {x for _, x in points}
        if len(values) == 1:
            pod_limit[pod] = values.pop()
    bad = [p for p, x in pod_limit.items() if x == bad_bytes]
    good = [p for p, x in pod_limit.items() if x == good_bytes]
    oom_pods = {p for p, points in oom.items() if any(x > 0 for _, x in points)}

    if not bad:
        v.problems.append("현재 limit 으로 실행한 Pod 의 이력이 없다")
    else:
        last = max(limit[p][-1][0] for p in pod_limit)
        if bad_bytes not in {x for p, x in pod_limit.items() if limit[p][-1][0] == last}:
            v.problems.append("클러스터의 현재 limit 이 Git 의 값과 다르다")
    if not oom_pods & set(bad):
        v.problems.append("현재 limit 의 Pod 에서 OOMKilled 를 확인하지 못했다")
    if oom_pods - set(bad):
        v.problems.append("limit 을 낮추기 전 값에서도 OOMKilled 가 있었다(누수 또는 용량 부족 가능)")
    first_oom = min((t for p in oom_pods for t, x in oom[p] if x > 0), default=None)
    if first_oom is not None and first_oom + step < cause_time:
        v.problems.append("OOMKilled 가 설정 변경보다 먼저 시작됐다")

    seen = sorted({t for p in good for t, _ in ws.get(p, [])})
    healthy = len(seen) * step
    peak = max((x for p in good for _, x in ws.get(p, [])), default=None)
    if healthy < healthy_seconds or peak is None:
        v.problems.append(f"직전 값으로 정상 운영한 기록이 부족하다({int(healthy // 60)}분, 필요 {healthy_seconds // 60}분)")
    elif peak >= good_bytes:
        v.problems.append("직전 값에서도 사용량이 limit 에 닿았다")

    checked = 0
    for p in good:
        values = [x for _, x in ws.get(p, [])][1:]  # 첫 표본은 시작 직후라 뺀다
        if len(values) < MIN_TREND_SAMPLES:
            continue
        checked += 1
        third = len(values) // 3
        head, tail = statistics.median(values[:third]), statistics.median(values[-third:])
        if head > 0 and tail > head * leak_ratio:
            v.problems.append("직전 값 운영 중 메모리가 계속 늘었다(누수 의심)")
            break
    if not checked:
        v.problems.append("누수 추세를 확인할 표본이 부족하다")

    v.basis = {"healthy_seconds": int(healthy), "healthy_peak_bytes": int(peak) if peak is not None else None,
               "healthy_pods": len(good), "healthy_oom": len(oom_pods & set(good)), "bad_pods": len(bad),
               "first_oom_at": first_oom, "step_seconds": int(step)}
    return v
