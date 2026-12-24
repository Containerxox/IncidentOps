"""코드의 실제 AWS 호출·S3 키와 Terraform IAM 정책을 대조한다(로컬 전용, AWS 호출 없음).

python terraform/envs/dev/tests/iam_crosscheck.py   (저장소 루트)

검사:
  1. 코드가 부르는 API -> 필요한 IAM 액션이 정책에 모두 있다(빠짐 = 실환경 AccessDenied)
  2. 정책의 액션이 코드 호출이나 명시한 기반 권한(로그·VPC)으로 설명된다(남음 = 과한 권한)
  3. 코드가 쓰는 S3 키 예시가 정책의 리소스 패턴에 맞고, 정책의 S3 리소스 패턴마다 그것을 쓰는 코드 키가 있다
종료 코드: 문제 0 이면 0.
"""
from __future__ import annotations

import fnmatch
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
TF = Path(os.environ.get("IO_TF_DIR", ROOT / "terraform" / "envs" / "dev"))  # 음성 대조는 사본 경로를 준다

# API 호출 -> IAM 액션
GO_CALLS = {
    "GetObject": "s3:GetObject", "PutObject": "s3:PutObject", "ListObjectsV2": "s3:ListBucket",
    "DeleteObject": "s3:DeleteObject", "HeadObject": "s3:GetObject",
    "PutLogEvents": "logs:PutLogEvents", "CreateLogStream": "logs:CreateLogStream",
    "GetSecretValue": "secretsmanager:GetSecretValue",
}
PY_CALLS = {
    r"\.get_object\(": "s3:GetObject", r"\.put_object\(": "s3:PutObject", r"\.head_object\(": "s3:GetObject",
    r"\.delete_object\(": "s3:DeleteObject", r"\"list_objects_v2\"": "s3:ListBucket",
    r"\"list_journal_records\"": "aidevops:ListJournalRecords", r"\.get_backlog_task\(": "aidevops:GetBacklogTask",
    r"\.send_command\(": "ssm:SendCommand",
    r"\.get_secret_value\(": "secretsmanager:GetSecretValue", r"\.get_command_invocation\(": "ssm:GetCommandInvocation",
    # Kiro(iokiro): S3 는 감사 기록 래퍼 trail.call("s3", "get_object", ...) 로 부르고, L5 는 invoke(FunctionName=...) 로 부른다
    r'"s3", "get_object"': "s3:GetObject", r"\.invoke\(\s*FunctionName": "lambda:InvokeFunction",
}

# 코드 호출이 아니어도 필요한 권한(이유)
LAMBDA_LOGS = {"logs:CreateLogStream": "Lambda 런타임 로그", "logs:PutLogEvents": "Lambda 런타임 로그"}
VPC = {a: "Lambda VPC ENI(공식 문서)" for a in [
    "ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets",
    "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses"]}
# 승인된 설계 변경이지만 코드가 아직 없는 권한(코드 반영 뒤 이 목록에서 지운다)
PENDING: dict[str, dict[str, str]] = {}  # 2026-12-20: Collector 비밀 직접 조회(D45)가 코드에 반영돼 비었다
# 반대 방향: 코드는 쓰지만 단계 계획상 아직 주지 않는 권한(B1 은 증거 읽기만, 2026-12-23 결정 5). 정책에 들어오면 여기서 지운다
LATER: dict[str, dict[str, str]] = {"kiro": {"lambda:InvokeFunction": "제거함(2026-12-24, L5 호출은 수신기만). iokiro 코드는 T8 까지 보존"}}  # 2026-12-23 B2-1: Kiro 의 Lambda·비밀 권한이 정책에 들어와 비었다(GitHub 비밀은 리소스 단위로 B7, tftest 가 확인)

COMPONENTS = {
    "collector": {
        "tf": "iam_collector.tf", "lang": "go", "src": [ROOT / "collector" / "internal", ROOT / "collector" / "cmd"],
        "extra": {},
        # 코드의 키 리터럴(근거)과 그 키의 예시
        "keys": {
            '"state/counter.json"': ["state/counter.json"],
            '"state/open/"': ["state/open/dev/pg-dev/parking-guardian/backend/oom.json"],
            '"incidents/%04d/%02d/%s/"': ["incidents/2026/12/INC-001/evidence/pods.json",
                                          "incidents/2026/12/INC-001/manifest.json",
                                          "incidents/2026/12/INC-001/investigation.json"],
        },
        "list": ["state/open/"],
        # 없는 키 GetObject 가 404 가 되려면 조건 없는 ListBucket 이 필요하다(GetObject 에는 s3:prefix 가 없다. 2026-12-23 E5 503, V55)
        "list_unconditional": True,
    },
    "event_handler": {
        "tf": "lambda_event_handler.tf", "lang": "py",
        # L4 ZIP 에는 approver 패키지(승인 요청)도 들어간다
        "src": [ROOT / "lambdas" / "event_handler", ROOT / "lambdas" / "approval_executor" / "approver"],
        "extra": {**LAMBDA_LOGS, **VPC},
        "keys": {
            'STATE_PREFIX = "state/open/"': ["state/open/dev/pg-dev/parking-guardian/backend/oom.json"],
            'UNMATCHED_PREFIX = "unmatched/"': ["unmatched/task-1.json"],
            'agent/{ev.task_id}/investigation_summary.md': ["incidents/2026/12/INC-001/agent/task-1/investigation_summary.md"],
            'f"actions/threads/{channel}_{ts}.json"': ["actions/threads/C1_1.2.json"],
        },
        "list": ["state/open/"],
        "list_unconditional": True,  # 없는 키 404(Collector 와 같은 이유, 2026-12-23 §20-3 수정)
    },
    "approval_executor": {
        "tf": "lambda_approval_executor.tf", "lang": "py", "src": [ROOT / "lambdas" / "approval_executor"],
        "extra": {**LAMBDA_LOGS, **VPC},
        "keys": {
            'f"actions/threads/{channel}_{ts}.json"': ["actions/threads/C1_1.2.json"],
            'f"actions/{inc}/{aid}.json"': ["actions/INC-001/abc.json"],
            'f"actions/approvals/{channel}_{ts}.json"': ["actions/approvals/C1_1.2.json"],
            'STATE_PREFIX = "state/open/"': ["state/open/dev/pg-dev/parking-guardian/backend/oom.json"],
        },
        "list": ["state/open/"],
        "list_unconditional": True,
    },
    "listener": {
        "tf": "listener.tf", "lang": "py",
        "src": [ROOT / "listener" / "iolistener", ROOT / "lambdas" / "approval_executor" / "approver" / "store.py"],
        "extra": {},
        "keys": {'PREFIX = "actions/listener/"': ["actions/listener/C1_1.2.json"]},
        "list": ["actions/listener/"],
        "list_unconditional": True,
    },
    "kiro": {
        "tf": "kiro_host.tf", "lang": "py", "src": [ROOT / "kiro" / "iokiro"],
        # 없는 키를 404 로 받아야 approver.store.S3Store.get 이 None(없음)으로 처리한다(403 이면 예외)
        "extra": {"s3:ListBucket": "없는 키 404(S3Store.get), Collector·L4·L5 와 같은 이유"},
        "keys": {},
        # 읽기 전용: 코드의 키 근거와 예시가 GetObject 리소스에 맞는지, GetObject 리소스마다 읽는 코드가 있는지
        "read_keys": {
            'STATE_KEY = re.compile(r"^state/open/': ["state/open/dev/pg-dev/parking-guardian/backend/oom.json"],
            'SUMMARY_KEY = re.compile(r"^incidents/': ["incidents/2026/12/INC-001/agent/task-1/investigation_summary.md",
                                                       "incidents/2026/12/INC-001/evidence/pods.json"],
        },
        "list": [],
        "list_unconditional": True,
    },
}


def code_files(c: dict) -> list[Path]:
    ext = ".go" if c["lang"] == "go" else ".py"
    out = []
    for d in c["src"]:
        for p in [d] if d.is_file() else d.rglob(f"*{ext}"):
            if p.name.endswith("_test.go") or "tests" in p.parts or "__pycache__" in p.parts or "testdata" in p.parts:
                continue
            out.append(p)
    return out


def code_actions(c: dict, text: str) -> set[str]:
    acts = set()
    if c["lang"] == "go":
        for call, act in GO_CALLS.items():
            if re.search(rf"\.{call}\(|New{call}Paginator\(", text):
                acts.add(act)
    else:
        for pat, act in PY_CALLS.items():
            if re.search(pat, text):
                acts.add(act)
    return acts


def policy(tf_text: str) -> list[tuple[set[str], list[str]]]:
    """locals 의 *_policy 블록에서 (액션들, 리소스들) 문장 목록을 뽑는다."""
    m = re.search(r"_policy = \{(.*?)\n  \}\n\}", tf_text, re.S)
    if not m:
        raise SystemExit("정책 블록을 찾지 못했다")
    body = m.group(1)
    stmts = []
    for s in re.split(r"\n\s*\},\s*\n\s*\{|\n\s*\{\s*\n", body):
        a = re.search(r"Action\s*=\s*\[([^\]]*)\]", s, re.S)
        r = re.search(r"Resource\s*=\s*\[([^\]]*)\]", s, re.S)
        if a and r:
            acts = set(re.findall(r'"([a-z0-9-]+:[A-Za-z]+)"', a.group(1)))
            res = re.findall(r'"([^"]+)"', r.group(1))
            stmts.append((acts, res))
    return stmts


def s3_patterns(stmts, action: str) -> list[str]:
    out = []
    for acts, res in stmts:
        if action in acts:
            for r in res:
                m = re.match(r"\$\{aws_s3_bucket\.evidence\.arn\}/(.*)", r)
                if m:
                    out.append(m.group(1))
    return out


def _blocks(kind: str) -> list[tuple[str, str]]:
    """모든 *.tf 에서 resource "<kind>" "<이름>" { ... } 블록(이름, 본문). 최상위 블록 끝은 줄 첫 칸의 } 로 본다(fmt 기준)."""
    out = []
    for f in sorted(TF.glob("*.tf")):
        for m in re.finditer(rf'^resource "{kind}" "([^"]+)" \{{\n(.*?)^\}}', f.read_text(encoding="utf-8"), re.S | re.M):
            out.append((m.group(1), m.group(2)))
    return out


def kiro_static_checks() -> list[str]:
    """Kiro 호스트의 네트워크·IAM 연결을 정적으로 센다(mock 시험은 "다른 리소스가 더 생김"을 못 본다)."""
    p: list[str] = []
    kiro_sg = "aws_security_group.kiro[0].id"
    ing = [n for n, b in _blocks("aws_vpc_security_group_ingress_rule") if re.search(rf"^\s*security_group_id\s*=\s*{re.escape(kiro_sg)}", b, re.M)]
    if ing:
        p.append(f"kiro: Kiro SG 로 들어오는 규칙이 있다 {ing}(인바운드 0 이어야 한다)")
    eg = [b for n, b in _blocks("aws_vpc_security_group_egress_rule") if re.search(rf"^\s*security_group_id\s*=\s*{re.escape(kiro_sg)}", b, re.M)]
    if len(eg) != 1 or not all(re.search(r'ip_protocol\s*=\s*"tcp"', b) and re.search(r"from_port\s*=\s*443", b) and re.search(r"to_port\s*=\s*443", b) for b in eg):
        p.append(f"kiro: Kiro SG 나가는 규칙은 TCP 443 하나여야 한다(현재 {len(eg)}개)")
    if _blocks("aws_security_group_rule"):
        p.append("aws_security_group_rule 을 쓰지 않는다(규칙은 aws_vpc_security_group_*_rule)")
    for n, b in _blocks("aws_security_group"):
        if re.search(r"^\s*(ingress|egress)\s*\{", b, re.M):
            p.append(f"{n}: SG 인라인 ingress/egress 블록을 쓰지 않는다")
    cl = [n for n, b in _blocks("aws_vpc_security_group_ingress_rule") if re.search(rf"referenced_security_group_id\s*=\s*{re.escape(kiro_sg)}", b)]
    if cl != ["cluster_from_kiro"]:
        p.append(f"kiro: 클러스터 SG 로 가는 Kiro 규칙은 cluster_from_kiro 하나여야 한다(현재 {cl})")
    att = [b for n, b in _blocks("aws_iam_role_policy_attachment") if "aws_iam_role.kiro[0]" in b]
    if len(att) != 1 or "data.aws_iam_policy.ssm_core[0].arn" not in att[0]:
        p.append(f"kiro: Kiro 역할의 관리형 정책은 AmazonSSMManagedInstanceCore 하나여야 한다(현재 {len(att)}개)")
    inl = [n for n, b in _blocks("aws_iam_role_policy") if "aws_iam_role.kiro[0]" in b]
    if inl != ["kiro"]:
        p.append(f"kiro: Kiro 역할의 인라인 정책은 kiro 하나여야 한다(현재 {inl})")
    pol = [n for n, b in _blocks("aws_iam_policy_document")]
    if pol:
        p.append(f"aws_iam_policy_document 를 쓰지 않는다(정책은 locals 의 jsonencode, 대조 대상) {pol}")
    for f in sorted(TF.glob("*.tf")):
        t = f.read_text(encoding="utf-8")
        if f.name != "kiro_host.tf" and re.search(r"aws_iam_role\.kiro\[0\]\.(name|id)", t):
            p.append(f"kiro: {f.name} 가 Kiro 역할에 권한을 붙인다(kiro_host.tf 에서만)")
    return p


def lambda_sg_static_checks() -> list[str]:
    """L4·L5 SG 는 인바운드 0. mock 시험은 "다른 리소스가 더 생김"을 못 본다."""
    ing = [n for n, b in _blocks("aws_vpc_security_group_ingress_rule")
           if re.search(r"^\s*security_group_id\s*=\s*aws_security_group\.lambda_eks\[0\]\.id", b, re.M)]
    return [f"lambda_eks: 들어오는 규칙이 있다 {ing}(인바운드 0 이어야 한다)"] if ing else []


def switch_default_checks() -> list[str]:
    """켜고 끄는 값의 코드 기본값은 꺼짐이어야 한다. terraform test 는 로컬 tfvars 를 막으려고 값을 고정하므로 기본값은 여기서 본다."""
    text = (TF / "variables.tf").read_text(encoding="utf-8")
    want = {"enable_collector": "false", "enable_event_handler": "false", "enable_approval_executor": "false",
            "enable_kiro_host": "false", "enable_listener": "false", "event_rule_enabled": "false", "test_workloads": "[]"}
    out = []
    for name, value in want.items():
        m = re.search(rf'^variable "{name}" \{{\n.*?^  default\s*=\s*(\S+)', text, re.S | re.M)
        if not m or m.group(1) != value:
            out.append(f"variables.tf: {name} 의 기본값은 {value} 여야 한다(현재 {m.group(1) if m else None})")
    return out


def main() -> int:
    problems: list[str] = []
    for name, c in COMPONENTS.items():
        text = "\n".join(p.read_text(encoding="utf-8") for p in code_files(c))
        tf_text = (TF / c["tf"]).read_text(encoding="utf-8")
        stmts = policy(tf_text)
        granted = set().union(*(a for a, _ in stmts))
        used = code_actions(c, text)
        pending = PENDING.get(name, {})
        print(f"== {name}")
        print(f"   코드 호출 액션: {sorted(used)}")
        print(f"   정책 액션:     {sorted(granted)}")
        later = LATER.get(name, {})
        for a in sorted(used - granted):
            if a in later:
                print(f"   주지 않는 권한 {a}: {later[a]}")
            else:
                problems.append(f"{name}: 코드가 {a} 를 쓰는데 정책에 없다")
        for a in sorted(set(later) & granted):
            problems.append(f"{name}: 주지 않기로 한 {a} 가 정책에 있다")
        for a in sorted(set(later) - used):
            problems.append(f"{name}: LATER 의 {a} 를 코드가 쓰지 않는다")
        for a in sorted(granted - used):
            why = c["extra"].get(a) or pending.get(a)
            if why:
                print(f"   기반·대기 권한 {a}: {why}")
            else:
                problems.append(f"{name}: 정책의 {a} 를 코드가 쓰지 않는다(과한 권한)")
        for a in sorted(set(pending) & used):
            problems.append(f"{name}: {a} 가 코드에 반영됐다. PENDING 에서 지운다")
        if "s3:DeleteObject" in granted:
            problems.append(f"{name}: s3:DeleteObject 는 주지 않는다(설계 §8-1)")
        # S3 키
        rw = s3_patterns(stmts, "s3:PutObject")
        covered = {p: False for p in rw}
        for literal, samples in c["keys"].items():
            if literal not in text:
                problems.append(f"{name}: 코드에 키 근거 {literal!r} 가 없다(대조표 갱신 필요)")
            for k in samples:
                hit = [p for p in rw if fnmatch.fnmatchcase(k, p)]
                if not hit:
                    problems.append(f"{name}: 코드 키 {k} 를 쓸 권한이 없다")
                for p in hit:
                    covered[p] = True
        for p, ok in covered.items():
            if not ok:
                problems.append(f"{name}: 정책 리소스 {p} 를 쓰는 코드 키가 없다(과한 범위)")
        if "read_keys" in c:
            if rw:
                problems.append(f"{name}: 읽기 전용 구성 요소에 s3:PutObject 가 있다")
            ro = s3_patterns(stmts, "s3:GetObject")
            rcov = {p: False for p in ro}
            for literal, samples in c["read_keys"].items():
                if literal not in text:
                    problems.append(f"{name}: 코드에 읽기 키 근거 {literal!r} 가 없다")
                for k in samples:
                    hit = [p for p in ro if fnmatch.fnmatchcase(k, p)]
                    if not hit:
                        problems.append(f"{name}: 코드 키 {k} 를 읽을 권한이 없다")
                    for p in hit:
                        rcov[p] = True
            for p, ok in rcov.items():
                if not ok:
                    problems.append(f"{name}: 읽기 리소스 {p} 를 읽는 코드 키가 없다(과한 범위)")
        # List: 조건 없는 버킷 목록(Collector) 또는 prefix 조건(Lambda 2개, 미배포·미수정)
        if c.get("list_unconditional"):
            if re.search(r'"s3:prefix"', tf_text):
                problems.append(f"{name}: ListBucket 에 s3:prefix 조건이 있다(없는 키가 403 이 된다)")
            if not re.search(r'Action\s*=\s*\["s3:ListBucket"\]\s*\n\s*Resource\s*=\s*\[aws_s3_bucket\.evidence\.arn\]', tf_text):
                problems.append(f"{name}: ListBucket 리소스가 증거 버킷 하나가 아니다")
            continue
        cond = re.findall(r'"s3:prefix"\s*=\s*\[([^\]]*)\]', tf_text)
        prefixes = set(re.findall(r'"([^"]+)"', cond[0])) if cond else set()
        for lp in c["list"]:
            if lp not in prefixes:
                problems.append(f"{name}: 목록 조회 prefix {lp} 가 조건에 없다")
        extra_p = {p for p in prefixes if not any(fnmatch.fnmatchcase(p, lp) or fnmatch.fnmatchcase(p, lp + "*") for lp in c["list"])}
        for p in sorted(extra_p):
            problems.append(f"{name}: 목록 조회 prefix {p} 를 코드가 쓰지 않는다")
    # Collector 기본 비밀 이름(Go config) == Terraform var.secret_names 기본값(정책 리소스)
    go_cfg = (ROOT / "collector" / "internal" / "config" / "config.go").read_text(encoding="utf-8")
    tf_vars = (TF / "variables.tf").read_text(encoding="utf-8")
    for go_field, tf_key in [("SecretOpsAgentWebhook", "ops_agent_webhook"), ("SecretSlackBot", "slack_bot")]:
        g = re.search(rf'{go_field}: "([^"]+)"', go_cfg)
        t = re.search(rf'{tf_key}\s*=\s*"([^"]+)"', tf_vars)
        if not g or not t or g.group(1) != t.group(1):
            problems.append(f"collector: 기본 비밀 이름 {go_field}({g and g.group(1)}) 와 Terraform {tf_key}({t and t.group(1)}) 가 다르다")
        else:
            print(f"   비밀 이름 일치: {go_field} = {tf_key} = {g.group(1)}")
    problems += kiro_static_checks()
    problems += lambda_sg_static_checks()
    problems += switch_default_checks()
    print()
    if problems:
        print("문제:")
        for p in problems:
            print(" -", p)
        return 1
    print("문제 없음")
    return 0


if __name__ == "__main__":
    sys.exit(main())
