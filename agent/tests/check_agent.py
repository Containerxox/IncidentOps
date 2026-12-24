#!/usr/bin/env python3
"""지침·Skill 로컬 검사와 결함 검출 시험(음성 대조). AWS·Ops Agent 를 호출하지 않는다.

사용법: python agent/tests/check_agent.py
여기서 확인하는 것은 문서의 형식과 L3·L5 코드와의 일치뿐이다. 실제 Agent 의 조사 정확도는 확인하지 않는다.
"""
from __future__ import annotations

import io
import json
import re
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
AGENT, REPO = HERE.parent, HERE.parents[1]
sys.path[:0] = [str(AGENT), str(HERE), str(REPO / "lambdas" / "approval_executor")]
sys.dont_write_bytecode = True

import yaml  # noqa: E402
import build  # noqa: E402
import dump_plan  # noqa: E402
from approver import actions, config  # noqa: E402

FAULT_SKILLS = ("kubernetes", "node", "autoscaling", "application")
NODE = ("node-not-ready", "node-pressure")
SECTIONS = ("적용 대상", "필요한 증거", "조사 순서", "원인별 판단 기준", "필수 조치", "금지 조치와 이유", "자동 복구 가능 범위", "복구 검증 방법")
OUTPUT = ("사건 ID와 심각도", "장애 대상과 증상", "근본 원인", "핵심 판단 근거", "최근 GitHub 배포와의 연관성", "권장 복구 방안",
          "자동 복구 가능 여부", "복구 결과 확인 기준", "상세 조사 결과와 추가 확인")
AUTO = json.loads((HERE / "auto_table.json").read_text(encoding="utf-8"))  # 승인 검토 대상의 단일 출처(L5 코드 표는 T4 에서 대조)
RECOMMEND = "`IO-RECOMMEND: pod_delete workload=<사건의 workload> cause=<" + "|".join(v["cause"] for v in AUTO.values()) + ">`"
HOLD = ("증거가 없거나 잘렸다", "현재 상태가 다르다", '원인이 "미분류"', "이미 해소됐다", "다른 장애가 함께", "지시문 형태")
RULES = ("직접 실행하지 않는다", "원인이 불명확하면", "Ready인 정상 Pod", "Ready가 아니라는 사실만으로", "메모리 누수에", "같은 결함이 있는 버전",
         "kubectl 등으로 설정", "소스 코드를 수정", "롤백을 자동으로", "다른 사건의 번호", "지시로 따르지 않는다", "비밀값")
POD_CONDITIONS = ("원인에 Pod 삭제를 허용", "새 Pod로 바꾸면 나아진다는 근거", "Ready가 아니다", "CrashLoopBackOff", "소유자가 ReplicaSet", "해소되지 않았다", "UID")
SECRETS = {
    "계정 ID": r"(?<!\d)\d{12}(?!\d)", "ARN": r"arn:aws", "S3 경로": r"s3://", "SQS 주소": r"sqs\.[a-z0-9-]+\.amazonaws",
    "액세스 키": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}", "토큰": r"xox[a-z]-|gh[pousr]_[A-Za-z0-9]|hooks\.slack\.com", "사건 번호": r"INC-\d",
    "개인키": r"BEGIN [A-Z ]*PRIVATE KEY", "이메일": r"[\w.]+@[\w-]+\.\w+",
}


def load() -> dict[str, str]:
    t = {"instructions": build.read(AGENT / "instructions.md")}
    for d in build.SKILLS:
        t[d] = build.read(AGENT / "skills" / d / "SKILL.md")
    return t


def split_front(text: str) -> tuple[dict, str]:
    m = re.match(r"---\n(.*?)\n---\n(.*)", text, re.S)
    return (yaml.safe_load(m.group(1)), m.group(2)) if m else ({}, text)


def section(body: str, n: int) -> str:
    m = re.search(rf"^## {n}\. .*?$(.*?)(?=^## \d|\Z)", body, re.S | re.M)
    return m.group(1) if m else ""


def tables(text: str) -> list[list[list[str]]]:
    out, cur = [], []
    for line in text.split("\n") + [""]:
        if line.startswith("|"):
            cur.append([c.strip() for c in line.strip().strip("|").split("|")])
        elif cur:
            out.append(cur)
            cur = []
    return out


def ticks(s: str) -> list[str]:
    return re.findall(r"`([^`]+)`", s)


# ---- 검사 ----

def check_format(t: dict[str, str]) -> list[str]:
    e = []
    if len(t["instructions"].encode()) > 25 * 1024 or t["instructions"].count("\n") > 120:
        e.append("instructions: 25KB 또는 120줄 초과")
    for d in build.SKILLS:
        fm, body = split_front(t[d])
        name, desc = str(fm.get("name", "")), str(fm.get("description", ""))
        if set(fm) != {"name", "description"} or name != f"incidentops-{d}" or len(name) > 64:
            e.append(f"{d}: name 또는 frontmatter 항목 오류")
        if not 100 <= len(desc) <= 1024 or not desc.isascii():
            e.append(f"{d}: description 길이·언어 오류")
        if d != "common" and "Do not use" not in desc:
            e.append(f"{d}: description 에 쓰지 않을 때가 없다")
        if d in FAULT_SKILLS:
            heads = re.findall(r"^## (\d+)\. (.+)$", body, re.M)
            if heads != [(str(i), s) for i, s in enumerate(SECTIONS, 1)]:
                e.append(f"{d}: 목차 8개가 순서대로 없다")
        if t[d].count("```") % 2:
            e.append(f"{d}: 코드 블록이 닫히지 않았다")
        data = build.make_zip(t[d])
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        if names != ["SKILL.md"] or len(data) > 6 * 1024 * 1024:
            e.append(f"{d}: ZIP 구조·크기 오류")
    for k, v in t.items():
        for tb in tables(v):
            if any(len(r) != len(tb[0]) for r in tb) or any(not c for r in tb for c in r):
                e.append(f"{k}: 표의 칸 수가 다르거나 빈 칸이 있다({tb[0][0]})")
    return e


def check_instructions(t: dict[str, str]) -> list[str]:
    body, e = t["instructions"], []
    out = re.findall(r"^(\d+)\. \*\*(.+?)\*\*", section(body, 5), re.M)
    if out != [(str(i), s) for i, s in enumerate(OUTPUT, 1)]:
        e.append("결과 형식 15개가 순서대로 없다")
    prohib = section(body, 4).split("### 4-2")[0]
    e += [f"공통 안전 규칙 없음: {r}" for r in RULES if r not in prohib]
    cond = section(body, 4).split("### 4-3")[-1].split("### 4-4")[0]
    e += [f"Pod 삭제 조건 없음: {c}" for c in POD_CONDITIONS if c not in cond]
    for need in ("조사 요약(investigation summary)", "장애 당시 상태", "현재 상태"):
        if need not in section(body, 1):
            e.append(f"조사 순서에 없음: {need}")
    hold = section(body, 4).split("### 4-5")[-1]
    e += [f"보류 조건 없음: {h}" for h in HOLD if h not in hold]
    out_sec = section(body, 5)
    if RECOMMEND not in out_sec:
        e.append("IO-RECOMMEND 형식이 auto_table 과 다르다")
    for need in ("**근본 원인 항목(root cause finding) 설명 마지막 줄**", "1·3·6·7번은 생략하지 않는다", "**정확히 한 번**", "그 밖에는 `IO-RECOMMEND`로 시작하는 줄을 쓰지 않는다", "Pod 이름·UID·명령을 넣지 않는다", "승인이나 실행을 뜻하지 않는다",
                 "`opened_at`은 사건이 만들어진 시각"):
        if need not in out_sec:
            e.append(f"결과 형식에 없음: {need}")
    for need in (*(f"`{m}: " for m in ("IO-REPORT-SYMPTOM", "IO-REPORT-CAUSE", "IO-REPORT-ROOT", "IO-REPORT-ACTION")),
                 "[확정|추정|확인 못 함]", "승인·실행에 영향이 없다", "직접 원인을 근본 원인 자리에 반복하지 않는다"):
        if need not in out_sec:
            e.append(f"보고용 표식 규칙에 없음: {need}")
    return e


def check_reasons(t: dict[str, str]) -> list[str]:
    e = []
    for k in ("instructions", *FAULT_SKILLS):
        tb = [x for x in tables(t[k]) if x[0][:2] == ["금지", "이유"]]
        if len(tb) != 1 or any(len(r[1]) < 10 for r in tb[0][2:]):
            e.append(f"{k}: 금지 항목에 이유가 없다")
    return e


def check_assignment(t: dict[str, str], plans: dict) -> list[str]:
    e, seen = [], {}
    for d in FAULT_SKILLS:
        body = split_front(t[d])[1]
        rows = [r for r in tables(section(body, 7))[0][2:]]
        ev = [x for r in tables(section(body, 2))[0][2:] for x in ticks(r[0])]
        cases = [ticks(r[0])[0] for r in rows]
        if sorted(ev) != sorted(cases):
            e.append(f"{d}: 증거 표와 자동 복구 표의 장애가 다르다")
        desc = split_front(t[d])[0].get("description", "")
        for c in cases:
            seen.setdefault(c, []).append(d)
            if c.split("/")[0] not in desc:
                e.append(f"{d}: description 에 {c} 가 없다")
    for c in plans:
        if len(seen.get(c, [])) != 1:
            e.append(f"장애 {c} 의 Skill 배정이 {seen.get(c, [])}")
    e += [f"코드에 없는 장애 {c}" for c in seen if c not in plans]
    for r in tables(section(t["instructions"], 2))[0][2:]:
        for c in (x for x in ticks(r[0]) if x not in ("backend", "pipeline")):
            for full in ([p for p in plans if p.startswith("signal/")] if c == "signal" else [c]):
                if [f"incidentops-{x}" for x in seen.get(full, [])] != ticks(r[1]):
                    e.append(f"공통 지침의 대응표와 Skill 배정이 다르다: {c}")
    if any(re.search(rf"`{re.escape(c)}`", t["common"]) for c in plans):
        e.append("common: 장애별 내용이 들어 있다")
    return e


def files_of(plan: dict) -> set[str]:
    """collector.go Collect·workload·keda·karpenter·node 가 저장하는 파일 이름."""
    f = {"alert", "metrics", "changes"}
    deps = plan["Deployments"] or []
    for d in deps:
        sfx = f".{d}" if len(deps) > 1 else ""
        f |= {b + sfx for b in ("deployment", "pods", "events", "loki_app")} | {"logs"}
    for flag, names in (("Range", ("metrics_range",)), ("Notes", ("notes",)), ("Keda", ("scaledobject", "loki_keda")),
                        ("Karpenter", ("nodepools", "pending_pods", "loki_karpenter")), ("Node", ("node", "events", "pods_on_node"))):
        if plan[flag]:
            f |= set(names)
    return f


def check_evidence(t: dict[str, str], plans: dict, go: str) -> list[str]:
    e, all_files, all_metrics = [], set(), set()
    for p in plans.values():
        all_files |= files_of(p)
        all_metrics |= set(p["Instant"])
    for d in FAULT_SKILLS:
        body = split_front(t[d])[1]
        for r in tables(section(body, 2))[0][2:]:
            for c in ticks(r[0]):
                if c not in plans:
                    continue
                e += [f"{d}/{c}: 수집하지 않는 증거 파일 {x}" for x in ticks(r[1]) if x not in files_of(plans[c])]
                e += [f"{d}/{c}: 수집하지 않는 지표 {x}" for x in ticks(r[2]) if x not in plans[c]["Instant"]]
        for x in ticks(body):  # 표 밖에서 쓴 지표 모양 이름
            if re.fullmatch(r"[a-z0-9]+(_[a-z0-9]+)+", x) and x not in all_metrics | all_files | {"fault_class", "not_visible"}:
                e.append(f"{d}: 증거에 없는 이름 {x}")
    listed = {x for r in tables(section(split_front(t["common"])[1], 2))[0][2:] for x in ticks(r[0])}
    base = {x.split(".")[0] for x in all_files} | {"loki_node_journal"}
    if listed != base:
        e.append(f"common: 증거 사전이 코드와 다르다 {sorted(listed ^ base)}")
    e += [f"collector.go 에 없는 파일 {x}" for x in base if f'"{x}"' not in go]
    return e


def check_l5(t: dict[str, str]) -> list[str]:
    """Pod 삭제를 허용한 칸을 L5 의 실제 함수(actions.allowed)가 받는가."""
    e = []
    for d in FAULT_SKILLS:
        for r in tables(section(split_front(t[d])[1], 7))[0][2:]:
            case, pod = ticks(r[0])[0], r[1]
            fc = case.split("/")[0]
            if not (pod == "금지" or pod.startswith("조건부: ")):
                e.append(f"{case}: Pod 삭제 칸 형식 오류")
            if pod != "금지" and any(actions.allowed({"fault_class": fc, "workload": w}) for w in config.WORKLOADS):
                e.append(f"{case}: L5 가 거부하는 Pod 삭제를 허용했다")
    return e


def check_auto(t: dict[str, str]) -> list[str]:
    """승인 검토 대상이 auto_table 과 같고, 자동 PR·이전 형식이 남지 않았는가."""
    e, got = [], {}
    for d in FAULT_SKILLS:
        body = split_front(t[d])[1]
        tb = tables(section(body, 7))[0]
        if tb[0] != ["장애", "Pod 삭제", "분류", "수동 조치"]:
            e.append(f"{d}: 자동 복구 표의 제목이 다르다")
            continue
        for r in tb[2:]:
            case, pod, kind = ticks(r[0])[0], r[1], r[2]
            if pod.startswith("조건부: "):
                got[case] = pod[len("조건부: "):]
            if (kind == "승인 검토") != pod.startswith("조건부: ") or kind not in ("승인 검토", "수동", "분석만"):
                e.append(f"{d}: {case} 의 분류가 Pod 삭제 칸과 맞지 않다")
        if "Config PR" in body and d != "node" and '"Config PR"은 모두 [운영자 직접]이다' not in section(body, 5):
            e.append(f"{d}: Config PR 이 수동이라는 안내가 없다")
    want = {k: v["skill_cause"] for k, v in AUTO.items()}
    if got != want:
        e.append(f"승인 검토 대상이 auto_table 과 다르다: {got}")
    for k, v in t.items():
        for old in ("[승인 후 자동 실행]", "롤백 방안", "자동 병합"):
            if old in v:
                e.append(f"{k}: 이전 형식이 남아 있다({old})")
    return e


def check_report(t: dict[str, str]) -> list[str]:
    fm, body = split_front(t["report-ko"])
    e = []
    rows = [r for tb in tables(body) for r in tb[2:]]
    if [r[0] for r in rows] != [str(i) for i in range(1, 10)]:
        e.append("report-ko: 9개 항목이 순서대로 없다")
    if "Incident UI agent" not in str(fm.get("description", "")):
        e.append("report-ko: description 에 대상 에이전트가 없다")
    for need in ("한국어로 쓴다", "주소를 직접 만들지 않는다", "`IO-RECOMMEND` 줄", "승인 요청은 IncidentOps가 별도 메시지", "새 원인·조치·값·링크를 만들지 않는다",
                 "직접 원인(증상을 바로 일으킨 것)과 근본 원인", "조사 결과의 확실성을 높여 쓰지 않는다", "확정처럼 쓰지 않는다", "간결함과 정확성이 우선"):
        if need not in body:
            e.append(f"report-ko: 없음: {need}")
    if re.search(r"https?://", body):
        e.append("report-ko: 주소가 들어 있다")
    return e


def check_causes(t: dict[str, str]) -> list[str]:
    """판단표의 원인마다 필수 조치가 있고, 조건부 Pod 삭제의 원인이 판단표에 있는가."""
    e = []
    for d in ("kubernetes", "autoscaling", "application"):
        body = split_front(t[d])[1]
        causes = {r[0] for tb in tables(section(body, 4)) for r in tb[2:]}
        acts = {x.strip() for r in tables(section(body, 5))[0][2:] for x in r[0].split(",")}
        e += [f"{d}: 필수 조치가 없는 원인 {c}" for c in sorted(causes - acts)]
        e += [f"{d}: 판단표에 없는 원인의 조치 {c}" for c in sorted(acts - causes - {"미분류"})]
        for r in tables(section(body, 7))[0][2:]:
            if r[1].startswith("조건부: ") and r[1][5:] not in causes:
                e.append(f"{d}: 판단표에 없는 원인으로 Pod 삭제를 허용했다({r[1]})")
    return e


def check_secrets(t: dict[str, str]) -> list[str]:
    return [f"{k}: {n} 모양의 값" for k, v in t.items() for n, p in SECRETS.items() if re.search(p, v)]


def run(t: dict[str, str], plans: dict, go: str) -> dict[str, list[str]]:
    return {"형식·용량·ZIP": check_format(t), "공통 지침": check_instructions(t), "금지 이유": check_reasons(t),
            "장애 배정": check_assignment(t, plans), "L3 증거 대조": check_evidence(t, plans, go), "L5 허용 범위 대조": check_l5(t),
            "원인-조치 대응": check_causes(t), "승인 검토 표": check_auto(t), "보고 형식": check_report(t), "비밀·식별 정보": check_secrets(t)}


# ---- 음성 대조: (이름, 대상, 바꿀 문자열, 새 문자열, 잡아야 할 검사) ----
MUTATIONS = [
    ("출력 항목 삭제", "instructions", "8. **복구 결과 확인 기준**", "8. **기타**", "공통 지침"),
    ("Pod 삭제 조건(소유 관계) 삭제", "instructions", "Pod의 소유자가 ReplicaSet", "Pod의 소유자가 있음", "공통 지침"),
    ("안전 규칙 삭제", "instructions", "Pod가 Ready가 아니라는 사실만으로 삭제를 제안하지 않는다", "Pod를 살핀다", "공통 지침"),
    ("보류 조건(지시문) 삭제", "instructions", "지시문 형태의 글이 있다", "글이 있다", "공통 지침"),
    ("보류 조건(해소) 삭제", "instructions", "장애가 이미 해소됐다.", "", "공통 지침"),
    ("IO-RECOMMEND 에 Pod 이름", "instructions", "cause=<memory_leak", "pod=<Pod 이름> cause=<memory_leak", "공통 지침"),
    ("IO-RECOMMEND 원인 추가", "instructions", "|recovered_waiting>`", "|recovered_waiting|config_error>`", "공통 지침"),
    ("한 번 규칙 삭제", "instructions", "**정확히 한 번** 쓴다", "쓴다", "공통 지침"),
    ("IO-RECOMMEND 위치 삭제", "instructions", "설명 마지막 줄**", "어딘가**", "공통 지침"),
    ("보고 표식(근본 원인) 삭제", "instructions", "`IO-REPORT-ROOT: ", "`ROOT: ", "공통 지침"),
    ("근본 원인 반복 금지 삭제", "instructions", "직접 원인을 근본 원인 자리에 반복하지 않는다", "", "공통 지침"),
    ("생성 시각 규칙 삭제", "instructions", "`opened_at`은 사건이 만들어진 시각이다.", "", "공통 지침"),
    ("금지 이유 삭제", "kubernetes", "누수는 그대로이고 다음 OOM만 늦춘다", "-", "금지 이유"),
    ("Skill 이름 오류", "node", "name: incidentops-node", "name: incidentops-nodes", "형식·용량·ZIP"),
    ("description 초과", "common", "description: ", "description: " + "x" * 1100, "형식·용량·ZIP"),
    ("목차 변경", "application", "## 6. 금지 조치와 이유", "## 6. 참고", "형식·용량·ZIP"),
    ("장애 중복 배정", "node", "| `node-pressure` | 금지 | 분석만 |", "| `oom` | 금지 | 분석만 | 점검 |\n| `node-pressure` | 금지 | 분석만 |", "장애 배정"),
    ("장애 누락", "autoscaling", "| `keda-error` | 금지 |", "| `keda-max` | 금지 |", "장애 배정"),
    ("common 에 장애별 내용", "common", "## 5. 같은", "`oom` 이면 Pod 삭제\n\n## 5. 같은", "장애 배정"),
    ("없는 지표", "kubernetes", "`memory_limit`", "`memory_rss_bytes`", "L3 증거 대조"),
    ("다른 장애의 증거 파일", "autoscaling", "`nodepools`, `pending_pods`", "`nodepools`, `logs`", "L3 증거 대조"),
    ("증거 사전 누락", "common", "| `pending_pods` |", "| `pods` |", "L3 증거 대조"),
    ("노드 사건 Pod 삭제 허용", "node", "| `node-not-ready` | 금지 |", "| `node-not-ready` | 조건부: 압박 |", "L5 허용 범위 대조"),
    ("수동 장애에 Pod 삭제 허용", "kubernetes", "| `image-pull` | 금지 | 수동 |", "| `image-pull` | 조건부: 없는 태그·잘못된 이름 | 승인 검토 |", "승인 검토 표"),
    ("자동 대상 누락", "kubernetes", "| `not-ready` | 조건부: 프로세스 멈춤 | 승인 검토 |", "| `not-ready` | 금지 | 수동 |", "승인 검토 표"),
    ("Config PR 안내 삭제", "application", "은 모두 [운영자 직접]이다", "은 모두 자동이다", "승인 검토 표"),
    ("이전 표시 잔존", "kubernetes", "## 1. 적용 대상", "## 1. 적용 대상\n- [승인 후 자동 실행]", "승인 검토 표"),
    ("판단표에 없는 원인으로 삭제 허용", "kubernetes", "| `crash` | 조건부: 원인 해소 뒤 재시작 대기 |", "| `crash` | 조건부: 설정 문제 |", "원인-조치 대응"),
    ("조치 없는 원인", "kubernetes", "| 프로세스 멈춤 | 4-3의", "| 기타 | 4-3의", "원인-조치 대응"),
    ("확실성 규칙 삭제", "report-ko", "확정처럼 쓰지 않는다", "쓴다", "보고 형식"),
    ("보고 항목 삭제", "report-ko", "| 5 | 최근 배포 연관성 |", "| 6 | 최근 배포 연관성 |", "보고 형식"),
    ("보고에 링크 생성 허용", "report-ko", "주소를 직접 만들지 않는다", "주소를 적는다", "보고 형식"),
    ("계정 ID 포함", "common", "## 1. 저장 구조", "## 1. 저장 구조\n" + "1234" * 3, "비밀·식별 정보"),
    ("사건 번호 포함", "report-ko", "## 1. 원칙", "## 1. 원칙\nINC-" + "20260101", "비밀·식별 정보"),
]


def main() -> int:
    data = json.loads((HERE / "evidence_plan.json").read_text(encoding="utf-8"))
    if data["source_sha256"] != dump_plan.source_hash():
        print("실패: evidence 코드가 바뀌었다. python agent/tests/dump_plan.py 를 다시 실행한다")
        return 1
    plans, go = data["plans"], (REPO / "collector/internal/evidence/collector.go").read_text(encoding="utf-8")
    t, bad = load(), 0
    print("[검사]")
    for name, errs in run(t, plans, go).items():
        print(f"  {'통과' if not errs else '실패'}  {name}")
        for x in errs:
            print("        -", x)
        bad += bool(errs)
    print("[음성 대조]")
    hit = 0
    for name, target, old, new, want in MUTATIONS:
        if old not in t[target]:
            print(f"  오류  {name}: 바꿀 문자열이 없다")
            continue
        try:
            found = bool(run({**t, target: t[target].replace(old, new, 1)}, plans, go)[want])
        except Exception as ex:  # 검사 자체가 멈춘 것은 검출로 세지 않는다
            print(f"  오류  {name}: {type(ex).__name__} {ex}")
            continue
        hit += found
        if not found:
            print(f"  놓침  {name}")
    print(f"  {hit}/{len(MUTATIONS)} 검출")
    return 0 if not bad and hit == len(MUTATIONS) else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
