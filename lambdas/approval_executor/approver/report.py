"""Slack 에 올리는 장애 조사 보고서의 해석·정제·문구. L4(승인 요청·조사 보고)와 L5(실행 결과)가 같이 쓴다.

원칙
  - Agent 가 쓴 글은 화면에 보여 주기만 한다. 여기서 만든 어떤 값도 대상 선정·승인 검증·실행에 쓰지 않는다.
  - 확인되지 않은 것을 채워 넣지 않는다. 구분할 정보가 없으면 "구분 정보 없음"이라고 쓴다.
  - 실행 요청은 코드가 실제로 보내는(보낸) Kubernetes API 요청만 쓴다. Agent 가 제안한 명령은 옮기지 않는다.
  - 항목마다 마스킹한다. 본문 전체를 마스킹하지 않는다(Pod UID 의 숫자 12자리가 계정 ID 로 가려지는 것을 막는다).
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from . import directive, mask, timeutil

KST = timezone(timedelta(hours=9))
FIELD_MAX = 300
MESSAGE_MAX = 3800  # Slack 권장 4000자 안쪽
LEVELS = ("확정", "추정", "확인 못 함")
RULE = "────────────────"
MARKS = {"IO-REPORT-SYMPTOM": "symptom", "IO-REPORT-CAUSE": "cause", "IO-REPORT-ROOT": "root", "IO-REPORT-ACTION": "action"}
FAULTS = {"not-ready": "Pod 준비 안 됨", "oom": "메모리 부족(OOM)", "crash": "반복 종료(CrashLoop)", "image-pull": "이미지 받기 실패",
          "rollout-stalled": "배포 정체", "http-probe": "HTTP 점검 실패", "signal": "서비스 지표 이상"}
_LINE = re.compile(r"^(IO-REPORT-(?:SYMPTOM|CAUSE|ROOT|ACTION)):\s*(.+)$")
_LEVEL = re.compile(r"^\[(확정|추정|확인 못 함)\]\s*(.+)$")
_URL = re.compile(r"(?i)\bhttps?://\S+")
_APPROVAL = re.compile(r"승인\s*INC-[0-9]+(?:\s+AP-[0-9a-f]+)?|\bAP-[0-9a-f]{8}\b|IO-(?:RECOMMEND|REPORT)[A-Z-]*:?")
_COMMAND = re.compile(r"(?i)\b(?:kubectl|helm|eksctl|terraform|aws\s+[a-z0-9-]+\s+[a-z])")
_UID = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_ARN_ROLE = re.compile(r"assumed-role/([A-Za-z0-9+=,.@_-]{1,64})/([A-Za-z0-9+=,.@_-]{1,64})$")


# ---------- 정제 ----------
def clean(value: Any, limit: int = FIELD_MAX) -> str:
    """외부에서 온 글 한 조각을 Slack 본문에 넣을 수 있게 만든다(한 줄, 멘션·링크·승인 문구 제거, 마스킹, 길이 제한)."""
    if not isinstance(value, str):
        return ""
    s = " ".join("".join(c if c.isprintable() else " " for c in value).split())
    s = _URL.sub("(링크 생략)", s)
    s = _APPROVAL.sub("(생략)", s)
    s = mask.text(s).replace("**", "").replace("```", "'")
    if len(s) > limit:
        s = s[: limit - 1].rstrip() + "…"
    if s.count("`") % 2:
        s = s.replace("`", "")
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _text(value: Any) -> str:
    s = clean(value)
    return "" if _COMMAND.search(s) else s


def safe_uid(uid: Any) -> str:
    return uid if isinstance(uid, str) and _UID.match(uid) else mask.text(str(uid or "확인 못 함"))[:64]


def safe_name(name: Any) -> str:
    return name if isinstance(name, str) and _NAME.match(name) else clean(str(name or "확인 못 함"), 80)


def kst(value: Any, seconds: bool = True) -> str:
    """ISO 문자열·datetime·Slack ts 를 KST 로. 읽을 수 없으면 "확인 못 함"."""
    t: datetime | None = value if isinstance(value, datetime) else None
    if isinstance(value, str) and value:
        if re.match(r"^[0-9]{9,11}\.[0-9]+$", value):
            t = datetime.fromtimestamp(float(value), timezone.utc)
        else:
            t = timeutil.parse(value)
    if t is None or t.year < 2000:
        return "확인 못 함"
    return t.astimezone(KST).strftime("%m-%d %H:%M:%S" if seconds else "%m-%d %H:%M") + " KST"


def principal(username: Any) -> str:
    """API 서버가 본 주체. ARN 이면 역할 이름과 세션만 남긴다(계정 ID 를 넣지 않는다)."""
    if not isinstance(username, str) or not username:
        return ""
    hit = _ARN_ROLE.search(username)
    if hit:
        return f"{hit.group(1)} (세션 {hit.group(2)})"
    return clean(username, 120)


# ---------- Agent 조사 결과 해석 ----------
def parse_marks(summary: str) -> dict[str, str]:
    """IO-REPORT 표식 줄. 항목이 두 번 이상이거나 형식이 틀리면 그 항목은 버린다."""
    seen: dict[str, list[str]] = {}
    for raw in (summary or "").splitlines():
        hit = _LINE.match(raw.strip().strip("`").strip())
        if hit:
            seen.setdefault(MARKS[hit.group(1)], []).append(hit.group(2).strip())
    out: dict[str, str] = {}
    for name, values in seen.items():
        if len(values) != 1:
            continue
        if name in ("cause", "root"):
            hit = _LEVEL.match(values[0])
            body = _text(hit.group(2)) if hit else ""
            if body:
                out[name], out[f"{name}_level"] = body, hit.group(1)
        elif _text(values[0]):
            out[name] = _text(values[0])
    return out


def _level_of(title: str) -> str:
    """finding 제목에 적힌 확정 수준. 표시가 없으면 빈 값이다."""
    if re.search(r"^\[추정\]|[ ,(\[]추정[)\]]", title):
        return "추정"
    return "확정" if re.search(r"^\[확정\]|[ ,(]확정\)$", title) else ""


def from_records(records: dict[str, Any]) -> dict[str, str]:
    """구조화된 journal 기록(investigation_summary, finding, mitigation_summary)에서 대체 표시를 만든다.

    finding 이 cause 와 root_cause 로 나뉜 때만 root_cause 를 근본 원인으로 쓴다. root_cause 하나뿐이면 실제 내용이
    직접 원인인 경우가 있어 "Agent 판정 원인"으로만 쓴다.
    """
    out: dict[str, str] = {}
    summ = records.get("investigation_summary") if isinstance(records.get("investigation_summary"), dict) else {}
    titles = [t for t in (_text(x.get("title")) for x in summ.get("symptoms") or [] if isinstance(x, dict)) if t]
    if titles:
        out["symptom"] = clean(" / ".join(titles[:2]))
    kinds = {x.get("id"): x.get("finding_type") for x in records.get("findings") or [] if isinstance(x, dict)}
    found: dict[str, str] = {}
    for f in summ.get("findings") or []:
        if isinstance(f, dict) and _text(f.get("title")):
            found.setdefault(str(kinds.get(f.get("id")) or ""), _text(f.get("title")))
    cause, root = found.get("cause"), found.get("root_cause")
    if cause and root:
        out.update(cause=cause, cause_level=_level_of(cause), root=root, root_level=_level_of(root))
        # 수준 표시가 없으면 키를 두지 않는다(diagnose 가 빈 값을 옮기지 않는다)
    elif cause or root:
        one = cause or root or ""
        out.update(cause=one, cause_level=_level_of(one), cause_label="Agent 판정 원인")
    mit = records.get("mitigation_summary") if isinstance(records.get("mitigation_summary"), dict) else {}
    inner = mit.get("mitigation_summary") if isinstance(mit.get("mitigation_summary"), dict) else {}
    action = _text(inner.get("action"))
    if action:
        out["action"] = action
    return out


def diagnose(summary: str, records: dict[str, Any] | None = None) -> dict[str, str]:
    """표식 -> 구조화 기록 -> "확인 못 함" 순서로 채운 진단. 지시문 형태의 글이 있으면 Agent 문장을 쓰지 않는다."""
    records = records or {}
    blob = {"investigation_summary.md": summary or "", "records.json": json.dumps(records, ensure_ascii=False, default=str)}
    if directive.scan(blob, evidence=False):
        return {"source": "blocked"}
    marks, fallback = parse_marks(summary), from_records(records)
    out: dict[str, str] = {}
    for name in ("symptom", "cause", "root", "action"):
        src = marks if name in marks else fallback
        for k in (name, f"{name}_level", f"{name}_label"):
            if src.get(k):
                out[k] = src[k]
    out["source"] = "io_report" if marks else ("structured" if fallback else "none")
    return out


def _quote(s: str) -> str:
    return "> " + s


# ---------- 표시용 다듬기(화면에만 적용한다. 상태·감사 기록에는 원문을 남긴다) ----------
_INTERNAL = ("판단표", "cause=", "reasoning", "실행 계획", "원인 분류", "pod_delete", "Lambda", "아래")


def plain_cause(s: str) -> str:
    """원인 문장에서 확정 수준 표시(머리말에 따로 쓴다)와 내부 용어가 든 괄호를 뺀다."""
    s = re.sub(r"\s*\((?:[^()]*(?:판단표|cause=)[^()]*|(?:확정|추정))\)", "", s)
    s = re.sub(r"^\[(?:확정|추정)\]\s*", "", s)
    return s.strip()


def plain_action(s: str, limit: int = 200) -> str:
    """권고문에서 내부 표시·UID·내부 용어 문장을 빼고 문장 단위로 줄인다."""
    s = s.replace("[운영자 직접]", "(운영자가 직접 수행)").replace("[개발팀 요청]", "(개발팀에 요청)")
    s = re.sub(r"\[[^\]]*자동[^\]]*\]\s*", "", s)
    s = re.sub(r"\s*\(UID [^()]*\)", "", s)
    s = re.sub(r"\s*\(cause=[^()]*\)", "", s)
    s = re.sub(r"승인 실행 Lambda(?:로|를 통해)\s*", "", s).replace("승인 실행 Lambda나 ", "")
    kept: list[str] = []
    for sentence in re.split(r"(?<=[.다]\.)\s+|(?<=\.)\s+(?=[가-힣A-Z\[(])", s.rstrip("…").strip()):
        sentence = sentence.strip()
        if not sentence or any(w in sentence for w in _INTERNAL) or not sentence.endswith((".", ")")):
            continue
        if kept and len(" ".join(kept + [sentence])) > limit:
            break
        kept.append(sentence)
    return " ".join(kept)


_REASONS: tuple[tuple[str, str], ...] = (
    (r"Pod 삭제 대상이 아니다", "이 장애 유형은 IncidentOps가 자동으로 복구하는 대상이 아닙니다."),
    (r"허용하지 않는 workload", "이 서비스는 자동 복구가 허용된 대상이 아닙니다."),
    (r"증거 위치 형식|확인할 수 없다\)|읽을 수 없거나", "조사 증거를 모두 확인할 수 없습니다."),
    (r"지시문 형태", "조사 자료에 명령처럼 보이는 글이 있어 안전을 위해 실행 계획을 만들지 않았습니다."),
    (r"IO-RECOMMEND 줄이 0개", "DevOps Agent가 Pod 삭제로 복구할 수 있다고 판단하지 않았습니다."),
    (r"IO-RECOMMEND", "조사 결과의 복구 판단이 이 사건의 대상·원인과 맞지 않거나 하나로 정해지지 않았습니다."),
    (r"해소됐다", "사건이 이미 해소됐습니다."),
    (r"재발", "재발한 사건이라 조사 결과가 지금 상황의 것인지 확인할 수 없습니다."),
    (r"^R1", "이 조사 결과를 이 사건의 것으로 확정할 수 없습니다."),
    (r"R2-3|startsAt|알림", "장애 알림이 지금도 발생 중인지 확인되지 않았습니다."),
    (r"R4-2", "대상 Pod가 이미 교체됐거나 삭제 중입니다."),
    (r"R4-7", "Kubernetes가 스스로 복구할 수 있는 상태라 지금은 삭제하지 않습니다."),
    (r"R4-", "대상 Pod의 상태나 소속이 삭제 조건에 맞지 않습니다."),
    (r"상태인 Pod 가 없다", "지금 장애 상태인 Pod가 없습니다. 스스로 복구됐을 수 있습니다."),
)


def plain_reason(reason: str) -> list[str]:
    """자동 복구를 하지 않는 내부 사유를 운영자 문장으로. 원문은 상태(proposal.reason)에 남는다."""
    out: list[str] = []
    for part in str(reason).split("; "):
        many = re.search(r"조건에 맞는 Pod 가 (\d+)개", part)
        if many:
            text = f"삭제 조건에 맞는 Pod가 {many.group(1)}개라서 대상을 하나로 정할 수 없습니다."
        else:
            text = next((t for rx, t in _REASONS if re.search(rx, part)),
                        "자동 복구 조건을 확인하지 못했습니다. 자세한 사유는 사건 기록에 있습니다.")
        if text not in out:
            out.append(text)
    return out


def plain_warning(warning: str, selecting: bool) -> str:
    """주의 문구. 대상 선정 근거는 승인 요청(selecting)에서만 보여 준다. 빈 문자열이면 표시하지 않는다."""
    if warning.startswith("알림은 workload"):
        return "알림은 workload 단위로 발생합니다. 대상 Pod는 각 Pod의 현재 상태를 확인해 골랐습니다." if selecting else ""
    if warning.startswith("R4-6"):
        return "같은 Deployment에 준비된 다른 Pod가 없습니다. 삭제하면 새 Pod가 준비될 때까지 요청을 처리할 Pod가 없습니다."
    return clean(re.sub(r"^R\d(?:-\d)?:\s*", "", warning))


def _level(value: str) -> str:
    return f"DevOps Agent 판단: {value}" if value else "확정 여부 표시 없음"


def analysis_lines(diag: dict[str, str]) -> list[str]:
    head = ["🔎 *조사 결과* — DevOps Agent 분석(참고용)", ""]
    if diag.get("source") == "blocked":
        return head + [_quote("조사 자료에 명령처럼 보이는 글이 있어 분석 내용을 표시하지 않습니다. 조사 카드를 확인해 주세요.")]
    lines = head + ["📋 *증상*", _quote(diag.get("symptom") or "조사 결과에서 읽지 못했습니다. 조사 카드를 확인해 주세요.")]
    cause = plain_cause(diag.get("cause") or "")
    level = diag.get("cause_level") or ""
    if not cause:
        lines += ["", "🔍 *원인*", _quote("조사 결과에서 읽지 못했습니다. 조사 카드를 확인해 주세요.")]
    elif level == "확인 못 함":
        lines += ["", "🔍 *원인* — 조사에서 확인하지 못했습니다", _quote(cause)]
    else:
        lines += ["", f"🔍 *원인* ({_level(level)})", _quote(cause)]
    root = plain_cause(diag.get("root") or "")
    if root and diag.get("root_level") == "확인 못 함":
        lines += ["", "🎯 *근본 원인* — 조사에서 확인하지 못했습니다", _quote(root)]
    elif root:
        lines += ["", f"🎯 *근본 원인* ({_level(diag.get('root_level') or '')})", _quote(root)]
    elif cause:
        lines += ["", "🎯 *근본 원인*", _quote("조사 결과에 직접 원인과 근본 원인을 구분한 정보가 없습니다.")]
    else:
        lines += ["", "🎯 *근본 원인*", _quote("조사 결과를 읽지 못해 알 수 없습니다.")]
    lines += ["", "💡 *DevOps Agent 권고* (참고 의견이며 실행 계획이 아닙니다)",
              _quote(plain_action(diag.get("action") or "") or "조사 카드의 권고 내용을 확인해 주세요.")]
    return lines


def brief(diag: dict[str, Any]) -> list[str]:
    """결과 메시지에 넣는 진단 요약."""
    cause = plain_cause(str(diag.get("cause") or ""))
    if not cause:
        return [_quote("원인: 조사 결과에서 읽지 못했습니다. 조사 카드를 확인해 주세요.")]
    level = str(diag.get("cause_level") or "")
    first = f"원인: {cause}" + (f" ({_level(level)})" if level and level != "확인 못 함" else "")
    root = plain_cause(str(diag.get("root") or ""))
    if root and diag.get("root_level") == "확인 못 함":
        second = "근본 원인: 조사에서 확인하지 못했습니다."
    elif root:
        second = f"근본 원인: {root}"
    else:
        second = "근본 원인: 직접 원인과 구분한 정보가 없습니다."
    return [_quote(first), _quote(second)]


# ---------- 메시지 ----------
def header(st: dict[str, Any], inc: str, icon: str, title: str) -> list[str]:
    key = st.get("key") if isinstance(st.get("key"), dict) else {}
    fault = str(key.get("fault_class") or "")
    return [
        f"{icon} *[{title}]* `{safe_name(key.get('workload'))}` — {FAULTS.get(fault, clean(fault, 40))} · {inc}",
        f"• 환경: `{clean(str(key.get('environment')), 40)}`",
        f"• 클러스터: `{clean(str(key.get('cluster')), 60)}`",
        f"• Namespace: `{safe_name(key.get('namespace'))}`",
        f"• 심각도: `{clean(str(st.get('severity') or '확인 못 함'), 20)}`",
        f"• 사건 생성: {kst(st.get('opened_at'))}",
    ]


def join(lines: list[str]) -> str:
    text = "\n".join(lines)
    return text if len(text) <= MESSAGE_MAX else text[: MESSAGE_MAX - 20].rstrip() + "\n…(길이 제한으로 생략)"


def request_block(calls: list[dict[str, Any]], uid: str) -> list[str]:
    """Kubernetes API 요청을 코드 블록으로. calls 는 planned_calls 또는 api_calls 의 항목이다."""
    out = ["```"]
    for c in calls:
        cond = c.get("condition") if isinstance(c.get("condition"), dict) else {}
        body = {"kind": "DeleteOptions", "apiVersion": "v1", "preconditions": {"uid": safe_uid(cond.get("uid") or uid)}}
        out.append(f"{clean(str(c.get('method')), 10)} {clean(str(c.get('path')), 300)}")
        out.append(json.dumps(body, separators=(",", ":")))
    out.append("```")
    return out


def approval_request(st: dict[str, Any], inc: str, diag: dict[str, str], call: dict[str, Any], target: dict[str, str],
                     info: dict[str, Any], warnings: list[str], window: int, phrase: str) -> str:
    reasons = [clean(r, 40) for r in info.get("reasons") or [] if r != "NotReady"]
    lines = header(st, inc, "🔴", "장애 조사 보고 · 복구 승인 요청")
    analysis = analysis_lines(diag)
    head, lines = lines, []
    lines += ["⚙️ *실행 계획* — IncidentOps가 현재 EKS 상태를 확인해 작성 (아직 실행하지 않았습니다)", "",
              "💻 *실행 예정 API 요청*", *request_block([call], target["uid"]),
              "🛡️ *대상*",
              f"• Pod: `{safe_name(target['pod'])}`",
              f"• UID: `{safe_uid(target['uid'])}`",
              f"• 현재 상태: 준비 안 됨(NotReady){' · ' + ', '.join(reasons) if reasons else ''} · 재시작 {info.get('restarts')}회",
              f"• 같은 Deployment의 준비된 다른 Pod: {info.get('ready_others')}개"]
    lines += [f"• ⚠️ {w}" for w in (plain_warning(str(x), True) for x in warnings) if w]
    lines += ["• ⚠️ 이 조치는 임시 완화이며, 근본 원인이 해결됐다는 뜻은 아닙니다.", RULE]
    lines += ["👉 *승인 방법*",
              "• 등록된 승인자가 이 스레드에 아래 한 줄을 그대로 입력해 주세요. 수정한 메시지는 인정하지 않습니다.",
              f"• 승인은 입력한 시각부터 {window // 60}분 동안 유효하며 한 번만 사용할 수 있습니다.",
              "• 실행 직전에 알림, 대상 UID와 소속, 현재 장애 상태를 다시 확인하고, 조건이 맞지 않으면 실행하지 않습니다.",
              "```", phrase, "```"]
    text = "\n".join([*head, RULE, *analysis, RULE, *lines])
    if len(text) > MESSAGE_MAX:  # 승인 문구는 끝에 있으므로 자르지 않고 분석 부분을 뺀다
        analysis = ["🔎 *조사 결과* — 길이 제한으로 생략했습니다. 조사 카드를 확인해 주세요."]
        text = "\n".join([*head, RULE, *analysis, RULE, *lines])
    return text


def investigation_only(st: dict[str, Any], inc: str, diag: dict[str, str], reason: str) -> str:
    """자동 복구 대상이 아닌 사건. 실행 계획과 승인란을 넣지 않는다."""
    lines = header(st, inc, "🟡", "장애 조사 보고 · 자동 복구 대상 아님")
    lines += [RULE, *analysis_lines(diag), RULE]
    lines += ["🚫 *IncidentOps가 자동 복구를 실행하지 않는 이유*", *[_quote(t) for t in plain_reason(reason)], "",
              "🧭 *운영자의 후속 대응이 필요합니다*",
              "• 승인할 수 있는 조치가 없으며, IncidentOps는 아무것도 실행하지 않습니다.",
              "• 위 권고는 DevOps Agent의 참고 의견입니다. 조사 카드의 근거를 확인한 뒤 직접 판단해 주세요.",
              "• 알림이 계속되면 대상 workload의 현재 상태와 최근 변경을 확인해 주세요."]
    return join(lines)


def config_review(st: dict[str, Any], inc: str, diag: dict[str, str]) -> str:
    """설정 오류로 보이는 사건. PR 은 아직 없다. 생성 여부는 Collector 가 같은 스레드에 알린다."""
    lines = header(st, inc, "🟡", "장애 조사 보고 · 설정 복원 검토 중")
    lines += [RULE, *analysis_lines(diag), RULE,
              "🧩 *다음 단계* — 설정 복원 Draft PR 검토",
              "• IncidentOps가 Git 변경 이력과 장애 전 메트릭을 다시 확인합니다.",
              "• 조건을 모두 확인한 경우에만 직전 정상 값으로 되돌리는 Draft PR을 만들고, 결과를 이 스레드에 알려 드립니다.",
              "• 아직 아무것도 바꾸지 않았습니다. PR은 운영자가 직접 검토하고 병합합니다."]
    return join(lines)


def verify_match(rec: dict[str, Any]) -> dict[str, Any]:
    """승인된 조치(대상·planned_calls)와 실제 시도한 요청(api_calls)의 비교. 확인할 수 없으면 not_verified."""
    target = rec.get("target") if isinstance(rec.get("target"), dict) else {}
    planned = rec.get("planned_calls") if isinstance(rec.get("planned_calls"), list) else []
    actual = rec.get("api_calls") if isinstance(rec.get("api_calls"), list) else None
    if not planned or not actual:
        return {"result": "not_verified", "reason": "실행 요청 기록이 없다"}
    if len(actual) != 1 or len(planned) != 1:
        return {"result": "mismatch", "reason": f"요청 수가 다르다(계획 {len(planned)}, 실제 {len(actual)})"}
    p, a = planned[0], actual[0]
    if a.get("outcome") == "not_sent":
        return {"result": "not_verified", "reason": "요청이 나가지 않았다"}
    cond = a.get("condition") if isinstance(a.get("condition"), dict) else {}
    checks = {"method": a.get("method") == p.get("method"), "path": a.get("path") == p.get("path"),
              "uid_condition": cond.get("uid") == target.get("uid")}
    if a.get("response_uid"):
        checks["response_uid"] = a["response_uid"] == target.get("uid")
    bad = [k for k, ok in checks.items() if not ok]
    return {"result": "mismatch" if bad else "match", "checked": sorted(checks), **({"different": bad} if bad else {})}


_RESULT_HEAD = {"executed": ("✅", "조치 실행 성공", "복구는 아직 확인 전입니다"), "failed": ("❌", "복구 실행 실패", "조치가 적용되지 않았습니다"),
                "external": ("⚠️", "복구 대상 외부 변경", "이 요청으로 삭제되지 않았습니다"),
                "uncertain": ("❓", "복구 실행 결과 확인 필요", "실행됐는지 확인하지 못했습니다")}
_CHECK_NAMES = {"method": "메서드", "path": "경로", "uid_condition": "UID 조건", "response_uid": "응답 UID"}
_RESULT_TEXT = {"ok": "API 서버가 Pod 삭제 요청을 받아들였습니다.", "api_rejected": "API 서버가 요청을 거부했습니다.",
                "not_sent": "요청을 보내지 못했습니다.",
                "target_replaced": "대상 Pod가 이미 바뀌었거나 없어져, 이 요청으로는 삭제되지 않았습니다.",
                "unknown": "요청이 처리됐는지 확인하지 못했습니다."}
_UNKNOWN_NOTES = (("아직 그대로", "조회 결과 Pod는 아직 그대로입니다. 요청이 늦게 처리될 수 있습니다."),
                  ("삭제(교체)됐지만", "조회 결과 Pod는 교체됐지만, 이 요청의 결과인지는 확인할 수 없습니다."),
                  ("조회도 실패", "확인 조회도 실패했습니다."))


def _identity(rec: dict[str, Any], function: str) -> str:
    """SelfSubjectReview 로 확인한 주체만 쓴다. 역할·세션이 함수 이름과 같으면 한 번만 말한다."""
    who = rec.get("executor_identity") if isinstance(rec.get("executor_identity"), dict) else {}
    value = str(who.get("principal") or "")
    if not value:
        return "확인하지 못했습니다"
    hit = re.match(r"^(\S+) \(세션 (\S+)\)$", value)
    if not hit:
        return f"`{clean(value, 120)}`"
    role, session = hit.group(1), hit.group(2)
    if role == session == function:
        return "실행 함수와 같은 이름의 IAM 역할·세션 (SelfSubjectReview로 확인)"
    name = f"IAM 역할 `{clean(role, 80)}`"
    return name if role == session else f"{name}, 세션 `{clean(session, 80)}`"


def result(st: dict[str, Any], inc: str, rec: dict[str, Any], diag: dict[str, Any], approver_link: str,
           notes: list[str]) -> str:
    status = rec["status"]
    icon, title, tail = _RESULT_HEAD[status]
    key = st.get("key") if isinstance(st.get("key"), dict) else {}
    target = rec.get("target") if isinstance(rec.get("target"), dict) else {}
    ex = rec.get("executor") if isinstance(rec.get("executor"), dict) else {}
    approval = rec.get("approval") or {}
    function = str(ex.get("function") or "")
    lines = [f"{icon} *[{title}]* `{safe_name(key.get('workload'))}` — {tail} · {inc}", RULE,
             "🔎 *조사 결과* — DevOps Agent 분석(참고용)", *brief(diag), "",
             "👤 *승인자*", f"• <@{approval.get('user') or ''}> ({approver_link})", "",
             "🤖 *실행 주체*", f"• 실행 함수: {'`' + clean(function, 80) + '`' if function else '확인하지 못했습니다'}",
             f"• EKS 인증 주체: {_identity(rec, function)}", ""]

    calls = [c for c in rec.get("api_calls") or [] if isinstance(c, dict)]
    last = calls[-1] if calls else {}
    outcome = last.get("outcome")
    if not calls:
        lines += ["💻 *API 요청*", _quote("전송 여부를 확인할 수 없습니다(실행 요청 기록이 없습니다).")]
    elif all(c.get("outcome") == "not_sent" for c in calls):
        lines += ["💻 *API 요청*", _quote("요청이 전송되지 않았습니다.")]
    elif status == "uncertain" or outcome != "response":
        lines += ["💻 *전송을 시도한 API 요청* (처리 여부는 확인되지 않았습니다)", *request_block(calls, str(target.get("uid") or ""))]
    else:
        lines += ["💻 *보낸 API 요청*", *request_block(calls, str(target.get("uid") or ""))]

    match = rec.get("match") if isinstance(rec.get("match"), dict) else verify_match(rec)
    names = " · ".join(_CHECK_NAMES[k] for k in match.get("checked") or [] if k in _CHECK_NAMES)
    shown = {"match": f"✅ 승인한 조치와 요청 내용이 같습니다 ({names}). API 성공 여부와는 별개입니다.",
             "mismatch": "❌ 승인한 조치와 요청 내용이 다릅니다: " +
                         (", ".join(_CHECK_NAMES.get(k, k) for k in match.get("different") or []) or "요청 수"),
             "not_verified": "❓ 전송된 요청이 없거나 기록이 없어 대조하지 못했습니다."}[match["result"]]
    lines += ["", "⚖️ *승인 내용 대조*", f"• {shown}", "", "📨 *API 응답*"]
    code = str(rec.get("result_code") or "")
    text = _RESULT_TEXT.get(code) or clean(re.sub(r"R\d(?:-\d)?:\s*", "", str(rec.get("detail") or "")), 300)
    lines.append(f"• {text}")
    if code == "unknown":
        lines += [f"• {t}" for needle, t in _UNKNOWN_NOTES if needle in str(rec.get("detail") or "")]
    if last.get("http_status") is not None:
        lines.append(f"• HTTP 상태: {int(last['http_status'])}")

    lines += ["", "🕒 *시각* (KST, 순서대로)", f"• 승인 입력: {kst(approval.get('ts'))}"]
    if outcome == "not_sent":
        lines.append(f"• 전송 시도: {kst(last.get('attempted_at'))}")
    elif calls:
        lines.append(f"• 요청 전송 시도: {kst(last.get('attempted_at'))}")
        lines.append(f"• 응답 수신: {kst(last.get('finished_at'))}" if outcome == "response" else "• 응답 수신: 확인하지 못했습니다")
    lines += ["", f"• 대상: `{safe_name(target.get('pod'))}` · 조치 번호 `{str(rec.get('action_id') or '')[:12]}`"]
    lines += [f"• ⚠️ {w}" for w in (plain_warning(str(x), False) for x in rec.get("warnings") or []) if w]
    lines += [RULE, *[f"• {n}" for n in notes]] if notes else []
    return join(lines)


_ID = re.compile(r"^[A-Za-z0-9:_-]{1,128}$")


def clean_id(v: Any) -> str:
    """형식을 확인한 식별자는 마스킹하지 않는다(UUID 의 숫자 12자리가 가려지면 대조할 수 없다)."""
    return v if isinstance(v, str) and _ID.match(v) else "확인 못 함"


# ---------- 승인 거부·중복 요청 답글 (원문 사유는 감사 기록과 로그에 남는다) ----------
_AGAIN = "승인 요청의 문구를 새 메시지로 그대로 입력해 주세요."
_HUMAN = "운영자가 사건과 대상의 현재 상태를 확인해 주세요."
# (원문 패턴, 거부 사유, 후속 대응). 위에서부터 처음 맞는 것을 쓴다
_REJECTS: tuple[tuple[str, str, str], ...] = (
    (r"이미 사용한 승인", "이미 사용한 승인입니다. 그 승인으로 진행한 처리의 결과는 이 답글에서 확인할 수 없습니다.",
     "스레드의 결과 답글을 먼저 확인하고, 필요하면 " + _AGAIN),
    (r"유효 시간", "승인 유효 시간이 지났습니다.", "다시 승인하려면 " + _AGAIN),
    (r"사용한 승인 메시지가 수정", "사용한 승인 메시지가 수정·삭제됐거나 더 이상 유효하지 않습니다.", _AGAIN),
    (r"승인 메시지가 수정", "수정한 승인 메시지는 인정하지 않습니다.", _AGAIN),
    (r"승인자 목록 밖", "등록된 승인자가 아닙니다.", "등록된 승인자가 " + _AGAIN),
    (r"봇이 쓴 승인", "봇이 작성한 승인은 인정하지 않습니다.", "등록된 승인자가 " + _AGAIN),
    (r"현재 승인 요청과 다르다", "사건 번호나 승인 ID가 현재 승인 요청과 다릅니다.", "가장 최근 승인 요청의 문구를 확인해 " + _AGAIN),
    (r"요청 메시지보다 앞선다", "승인 요청보다 먼저 작성된 승인입니다.", _AGAIN),
    (r"승인 메시지가 없다", "정해진 형식의 승인 메시지를 찾지 못했습니다.", _AGAIN),
    (r"요청 메시지가 없거나|게시 뒤 승인 요청 메시지가 수정|승인 요청 기록이 맞지 않", "승인 요청 메시지나 기록이 게시 당시와 달라 신뢰할 수 없습니다.", _HUMAN),
    (r"해소됐|해소됨", "사건이 이미 해소됐습니다.", "추가 승인은 필요하지 않습니다. 알림이 다시 발생하면 새 안내를 확인해 주세요."),
    (r"승인 대기 중인 조치안이 없", "승인 대기 중인 조치가 없습니다.", "가장 최근의 승인 요청과 결과 답글을 확인해 주세요."),
    (r"재발 전", "사건이 다시 발생해 이전 승인 요청은 사용할 수 없습니다.", _HUMAN),
    (r"다른 실행이 진행 중", "같은 사건의 다른 실행이 진행 중입니다. 그 실행의 결과는 이 답글로 알 수 없습니다.", "결과 답글을 기다려 주세요."),
    (r"상태·조치안이 바뀌었|선점이 이 요청의 것이 아니", "승인을 확인한 뒤 사건 상태나 조치안이 바뀌었습니다.", "최신 승인 요청과 결과 답글을 확인해 주세요."),
    (r"정식 스레드가 아니|등록되지 않은 스레드|다른 사건에 등록|색인|등록된 사건을 찾을 수 없", "이 스레드에서는 이 사건의 승인을 처리할 수 없습니다.",
     "사건의 원래 스레드에 있는 승인 요청을 확인해 주세요."),
    (r"이전 실행 기록", "이전 실행 기록을 읽지 못해 이전에 실행됐는지 확인할 수 없습니다.", "대상의 현재 상태와 실행 기록을 직접 확인해 주세요."),
    (r"조회 실패", "실행에 필요한 정보를 조회하지 못했습니다.", "원인이 해결된 뒤 " + _AGAIN),
    (r"^R1", "이 조사 결과를 이 사건의 것으로 확정할 수 없습니다.", _HUMAN),
    (r"승인 대상|사건 번호 형식", "승인 대상 정보가 사건 기록과 맞지 않습니다.", _HUMAN),
)


def reject_reply(inc: str, reason: str) -> str:
    """승인 거부 답글. 이 요청에서 실행하지 않았다는 것만 말한다(이전 요청의 실행 여부는 단정하지 않는다)."""
    head, sep, rest = str(reason).partition("\n- ")
    if sep:  # 실행 전·직전 재검증 실패: 항목별 사유
        why = plain_reason("; ".join(rest.split("\n- ")))
        follow = [_HUMAN, "조건이 회복된 뒤 " + _AGAIN]
        if "직전" in head:
            why.append("이번에 입력한 승인은 사용 처리되어 다시 쓸 수 없습니다.")
    else:
        why, follow = [], []
        for part in head.split("; "):
            hit = next(((t, f) for rx, t, f in _REJECTS if re.search(rx, part)), None)
            text, todo = hit if hit else (plain_reason(part)[0], _HUMAN)
            why += [text] if text not in why else []
            follow += [todo] if todo not in follow else []
    return join([f"⛔ *[승인 거부]* 이번 요청은 실행하지 않았습니다 · {inc or '사건 번호 확인 못 함'}", RULE,
                 "📌 *거부 사유*", *[_quote(t) for t in why], "",
                 "⚙️ *현재 실행 상태*", "• 이번 승인 요청으로는 Kubernetes에 변경 요청을 보내지 않았습니다.", "",
                 "👉 *후속 대응*", *[f"• {t}" for t in follow[:3]]])


_PREVIOUS = {"executed": ("조치 요청 처리됨", "이전 실행에서 삭제 요청이 처리됐습니다. 장애 복구 여부와는 별개입니다.", "Collector의 복구 확인 답글을 확인해 주세요."),
             "failed": ("조치 실패", "이전 실행에서 조치가 적용되지 않았습니다.", "알림이 계속되면 " + _HUMAN),
             "external": ("대상 외부 변경", "대상이 IncidentOps 밖에서 바뀌어, 이 조치로는 삭제되지 않았습니다.", _HUMAN),
             "uncertain": ("실행 여부 미확인", "이전 실행이 처리됐는지 확인하지 못했습니다. 실행되지 않았다고 단정할 수 없습니다.",
                           "대상 Pod의 현재 상태를 직접 확인해 주세요.")}


def previous_notice(inc: str, rec: dict[str, Any], state_saved: bool) -> str:
    """이미 처리한 조치를 다시 요청했을 때의 안내."""
    title, state, todo = _PREVIOUS.get(str(rec.get("status")), ("결과 확인 필요", "이전 실행의 결과를 확인하지 못했습니다.", _HUMAN))
    target = rec.get("target") if isinstance(rec.get("target"), dict) else {}
    lines = [f"ℹ️ *[이미 처리된 조치]* {title} · {inc}", RULE,
             "⚙️ *현재 실행 상태*", _quote(state), "• 이번 요청에서는 다시 실행하지 않았습니다."]
    if target.get("pod"):
        lines.append(f"• 대상: `{safe_name(target.get('pod'))}`")
    if rec.get("finished_at"):
        lines.append(f"• 이전 처리 기록 시각: {kst(rec.get('finished_at'))}")
    lines.append(f"• 조치 번호: `{str(rec.get('action_id') or '')[:12]}`")
    if not state_saved:
        lines.append("• ⚠️ 사건 상태 기록을 갱신하지 못했습니다.")
    return join([*lines, "", "👉 *후속 대응*", f"• {todo}"])
