"""보고서 본문. 사건 번호·대상·식별자는 코드가 채우고, AI 문장은 한 줄로 만들어 정해진 자리에만 넣는다."""

from __future__ import annotations

from typing import Any

from approver import actions, mask

LIMIT = 3_900  # Slack 은 메시지 하나를 4,000자 이하로 권장한다
_VERDICT = {"match": "일치", "mismatch": "불일치", "unknown": "판단 불가"}
# Kiro 복구 Runbook 의 근본 원인 유형(policy.ROOT_CAUSES)을 사람이 읽는 말로
CAUSE = {"config_regression": "설정 회귀(최근 Config 변경)", "config_error": "설정 값 오류", "memory_leak": "메모리 누수(코드)", "code_defect": "코드 결함",
         "recovered_waiting": "원인 해소 뒤 재시작 대기", "process_hung": "프로세스 멈춤", "registry_or_permission": "레지스트리·권한 문제",
         "dependency": "의존 서비스 장애", "capacity": "용량·한도", "unclassified": "분류하지 못함"}


def block(inc: str, kind: str, target: dict[str, str]) -> tuple[str, str]:
    """(조치 블록 한 줄, action_id). 형식과 계산은 L5 의 actions 를 쓴다."""
    aid = actions.action_id(inc, kind, target)
    keys = [k for k in actions.KEYS[kind] if k != "action_id"]
    return " ".join([actions.MARK, f"kind={kind}", *(f"{k}={target[k]}" for k in keys), f"action_id={aid}"]), aid


def line(s: Any, n: int) -> str:
    """AI 문장을 안전한 한 줄로: 줄바꿈·백틱·별표 제거, 마스킹, Slack 멘션·링크 문자 치환."""
    t = mask.cut(" ".join(str(s).replace("`", "'").replace("*", "").split()), n)
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render(run: dict[str, Any], d: dict[str, Any], now: dict[str, Any], *, plan: dict[str, Any] | None, reasons: list[str],
           resolved: bool = False, pr_url: str = "") -> str:
    """plan = {kind, target, detail[]} 이면 승인 요청, 없으면 보고 전용(reasons 에 이유). 길면 AI 문장부터 줄인다."""
    for n, items in ((400, 6), (280, 5), (200, 4), (140, 3), (90, 2), (50, 1)):
        text = "\n".join(_lines(run, d, now, plan, reasons, resolved, pr_url, n, items))
        if len(text) <= LIMIT:
            return text
    raise ValueError("보고서가 너무 길다")


def _lines(run: dict[str, Any], d: dict[str, Any], now: dict[str, Any], plan: dict[str, Any] | None, reasons: list[str], resolved: bool,
           pr_url: str, n: int, items: int) -> list[str]:
    def many(xs: list[Any], label: str) -> list[str]:
        more = [f"- {label}: 외 {len(xs) - items}건은 길이 제한으로 생략"] if len(xs) > items else []
        return [f"- {label}: {line(x, n)}" for x in xs[:items]] + more

    env, cluster, ns = run["key"].split("/")[:3]
    a = d["action"]
    out = [f"{'[개선 제안]' if resolved else '[장애 보고]'} {run['incident_id']} · {ns}/{run['workload']} · {run['fault_class']} ({env}/{cluster})",
           f"보고 요청 {run['request_id']} · 조사 {run['task_id']}",
           "*1. 증상과 영향*", f"- {line(d['symptom'], n)}",
           "*2. 원인: Ops Agent 조사 결과 원문*", *(f"&gt; {line(q, n)}" for q in d["cause_quotes"]),
           "*3. Kiro 요약과 현재 상태 비교*", f"- 요약: {line(d['cause_summary'], n)}",
           f"- 조사 결과와 비교: {_VERDICT[d['assessment']]}. {line(d['assessment_reason'], n)}",
           f"- 장애 당시: {line(d['state_then'], n)}", f"- 현재({now['checked_at']} 조회): {line(d['state_now'], n)}",
           f"- 근본 원인 유형(Kiro Runbook 분류): {CAUSE[d['root_cause_type']]}",
           "*4. 판단 근거*", *(f"- {line(e['file'], 90)}: {line(e['fact'], n)}" for e in d["evidence"][:items]),
           *many(d["facts"], "확인"), *many(d["assumptions"], "추정"), *many(d["unknowns"], "확인 못 함")]
    if plan:
        out += ["*5. 승인 대상(실행 예정, 아직 실행하지 않음)*", *(f"- {x}" for x in plan["detail"]), f"- 이유: {line(a['why'], n)}",
                f"- 예상 영향: {line(a['impact'], n)}", f"- 복구 확인 기준: {line(d['verification'], n)}", f"- 롤백(별도 승인 필요): {line(a['rollback'], n)}",
                "- 승인 방법: 승인 대상 확인 메시지가 올라온 뒤 이 스레드에 아래 문구를 그대로 입력", f"`{run['workload']} 승인`"]
    else:
        out += ["*5. 승인 대상*", "- 없음(보고 전용). 이유: " + line("; ".join(reasons) or "자동 실행할 수 있는 권고 조치가 없다", max(n, 300))]
        if d["hold_reason"].strip():
            out.append(f"- Kiro 보류 사유: {line(d['hold_reason'], n)}")
        if pr_url:
            out.append(f"- 검토용 PR(승인 대상 아님): {pr_url}")
    if d["operator_tasks"] or d["dev_requests"]:
        out += ["*6. 후속 작업*", *many(d["operator_tasks"], "운영자"), *many(d["dev_requests"], "개발팀")]
    if not resolved:  # 이미 해소된 사건에는 앞으로 확인할 복구가 없다
        out.append("복구 여부는 Collector 가 확인해 이 스레드에 알린다.")
    if plan:
        out.append(block(run["incident_id"], plan["kind"], plan["target"])[0])
    return out
