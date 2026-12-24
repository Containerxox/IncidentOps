"""IncidentOps RBAC 매니페스트 검사(로컬 전용). kustomize 로 렌더링한 결과를 읽는다.

python terraform/envs/dev/tests/rbac_check.py <k8s 렌더링 YAML> <k8s/recovery 렌더링 YAML>

확인(L5, 2026-12-20 승인 범위): 정확히 같은 규칙, resourceNames 가 L5 코드 설정과 같음,
RoleBinding subject 그룹이 Terraform 출력(approval_executor_k8s_group)과 같음.
확인(Collector, 2026-12-23 단계 5-0): 코드 호출 목록과 정확히 같은 읽기 규칙(쓰기·watch·secrets 0),
subject 는 ServiceAccount 하나이고 TF-IO Pod Identity 기본값(collector_namespace·collector_service_account)과 같음.
클러스터 범위 RBAC 는 Collector 의 승인된 ClusterRole 하나만 허용한다.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[4]
GROUP = "incidentops-approval-executor"

EXPECTED = {
    ("parking-guardian", "incidentops-approval-executor"): [
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "delete"]},
        {"apiGroups": ["apps"], "resources": ["replicasets", "deployments"], "verbs": ["get"]},
    ],
    ("monitoring", "incidentops-alertmanager-read"): [
        {"apiGroups": [""], "resources": ["services/proxy"], "resourceNames": ["__AM__"], "verbs": ["get"]},
    ],
}


# Collector: collector/internal/evidence/sources.go·collector.go·recovery.go 가 실제로 부르는 API(5-0 계획 §3-2)
COLLECTOR_ROLES = {
    ("parking-guardian", "incidentops-collector-read"): [
        {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get"]},
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]},
        {"apiGroups": [""], "resources": ["pods/log"], "verbs": ["get"]},
        {"apiGroups": [""], "resources": ["events"], "verbs": ["list"]},
        {"apiGroups": ["keda.sh"], "resources": ["scaledobjects"], "verbs": ["get"]},
    ],
    ("argocd", "incidentops-collector-argo-read"): [
        {"apiGroups": ["argoproj.io"], "resources": ["applications"], "verbs": ["get"]},
    ],
}
COLLECTOR_CLUSTER_ROLES = {
    "incidentops-collector-cluster-read": [
        {"apiGroups": [""], "resources": ["nodes"], "verbs": ["get"]},
        {"apiGroups": ["karpenter.sh"], "resources": ["nodepools"], "verbs": ["list"]},
    ],
}
FORBIDDEN_VERBS = {"create", "update", "patch", "delete", "deletecollection", "watch", "escalate", "bind", "impersonate", "*"}


def norm(rules):
    return sorted(
        (tuple(sorted(r.get("apiGroups", []))), tuple(sorted(r.get("resources", []))),
         tuple(sorted(r.get("resourceNames", []))), tuple(sorted(r.get("verbs", []))))
        for r in rules
    )


L4_GROUP = "incidentops-event-handler"


def recovery_checks(path: Path, root_docs: list, am: str, ns: str) -> list[str]:
    """k8s/recovery(루트에 포함, T7): L4 는 읽기만, 수신기는 RBAC 없음, 설정 값이 Terraform 과 같음."""
    docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
    p = []
    ids = {(d["kind"], d["metadata"].get("namespace"), d["metadata"]["name"]) for d in root_docs}
    if any((d["kind"], d["metadata"].get("namespace"), d["metadata"]["name"]) not in ids for d in docs):
        p.append("recovery 객체가 루트 렌더에 없다(루트 kustomization 에 recovery 가 빠졌다)")
    roles = [d for d in docs if d["kind"] in ("Role", "ClusterRole")]
    want = [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]},
            {"apiGroups": ["apps"], "resources": ["replicasets", "deployments"], "verbs": ["get"]}]
    if [(d["kind"], d["metadata"].get("namespace")) for d in roles] != [("Role", "parking-guardian")] or norm(roles[0]["rules"]) != norm(want):
        p.append("L4 Role 은 parking-guardian 의 pods get·list, replicasets·deployments get 하나여야 한다")
    binds = [d for d in docs if d["kind"] in ("RoleBinding", "ClusterRoleBinding")]
    got = sorted((b["kind"], b["metadata"].get("namespace"), b["roleRef"]["name"]) for b in binds)
    if got != [("RoleBinding", "monitoring", "incidentops-alertmanager-read"), ("RoleBinding", "parking-guardian", "incidentops-event-handler-read")]:
        p.append(f"L4 바인딩이 다르다: {got}")
    for b in binds:
        if b.get("subjects") != [{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": L4_GROUP}]:
            p.append(f"{b['metadata']['name']}: subject 는 그룹 {L4_GROUP} 하나여야 한다")
    tf = Path(os.environ.get("IO_TF_DIR", ROOT / "terraform/envs/dev"))
    lt, vt, et = (tf / "listener.tf").read_text(encoding="utf-8"), (tf / "variables.tf").read_text(encoding="utf-8"), (tf / "eks_access.tf").read_text(encoding="utf-8")
    if f'"{L4_GROUP}"' not in et:
        p.append("eks_access.tf 에 L4 그룹이 없다")
    by = {d["kind"]: d for d in docs}
    sa, cm, dep = by["ServiceAccount"], by["ConfigMap"]["data"], by["Deployment"]["spec"]["template"]["spec"]
    if f'service_account = "{sa["metadata"]["name"]}"' not in lt or sa["metadata"]["namespace"] != ns or dep["serviceAccountName"] != sa["metadata"]["name"]:
        p.append("수신기 ServiceAccount 가 Pod Identity 연결과 다르다")
    if sa.get("automountServiceAccountToken") is not False or dep.get("automountServiceAccountToken") is not False:
        p.append("수신기에 Kubernetes API 토큰을 마운트하지 않는다")
    prefix = re.search(r'variable "name_prefix"[^}]*default\s*=\s*"([^"]+)"', vt, re.S).group(1)
    secret = re.search(r'listener_slack\s*=\s*"([^"]+)"', vt).group(1)
    if cm["IO_APPROVER_FUNCTION"] != f"{prefix}-approval-executor" or cm["IO_LISTENER_SLACK_SECRET"] != secret:
        p.append("수신기 ConfigMap 의 함수·비밀 이름이 Terraform 과 다르다")
    return p


def main() -> int:
    docs = [d for d in yaml.safe_load_all(Path(sys.argv[1]).read_text(encoding="utf-8")) if d]
    cfg = (ROOT / "lambdas/approval_executor/approver/config.py").read_text(encoding="utf-8")
    am = re.search(r'ALERTMANAGER_SERVICE = "([^"]+)"', cfg).group(1)
    am_ns = re.search(r'ALERTMANAGER_NAMESPACE = "([^"]+)"', cfg).group(1)
    out_tf = (Path(os.environ.get("IO_TF_DIR", ROOT / "terraform/envs/dev")) / "outputs.tf").read_text(encoding="utf-8")
    problems = []
    if f'value       = "{GROUP}"' not in out_tf:
        problems.append("Terraform 출력 approval_executor_k8s_group 이 RBAC 그룹과 다르다")
    if am_ns != "monitoring":
        problems.append(f"코드의 Alertmanager 네임스페이스({am_ns})가 RBAC(monitoring)와 다르다")

    vtf = (Path(os.environ.get("IO_TF_DIR", ROOT / "terraform/envs/dev")) / "variables.tf").read_text(encoding="utf-8")
    sa_ns = re.search(r'variable "collector_namespace"[^}]*default\s*=\s*"([^"]+)"', vtf, re.S).group(1)
    sa_name = re.search(r'variable "collector_service_account"[^}]*default\s*=\s*"([^"]+)"', vtf, re.S).group(1)
    sa_subject = [{"kind": "ServiceAccount", "name": sa_name, "namespace": sa_ns}]
    if not any(d["kind"] == "ServiceAccount" and d["metadata"]["name"] == sa_name and d["metadata"].get("namespace") == sa_ns for d in docs):
        problems.append(f"ServiceAccount {sa_ns}/{sa_name}(TF-IO Pod Identity 기본값)가 렌더 결과에 없다")

    # recovery 와 내용이 완전히 같은 객체만 recovery_checks 에 맡긴다. 루트에서 내용이 바뀌면 아래 L5·Collector 검사에 걸린다
    recovery = [d for d in yaml.safe_load_all(Path(sys.argv[2]).read_text(encoding="utf-8")) if d]
    rbac = [d for d in docs if d["kind"] in ("Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding") and d not in recovery]
    for d in rbac:
        if d.get("metadata", {}).get("labels", {}).get("app.kubernetes.io/part-of") != "incidentops":
            problems.append(f"incidentops 라벨이 없는 RBAC: {d['kind']} {d['metadata']['name']}")
    # ---------------- L5
    roles = {(d["metadata"].get("namespace"), d["metadata"]["name"]): d for d in rbac if d["kind"] == "Role"}
    l5_roles = {k: v for k, v in roles.items() if k not in COLLECTOR_ROLES}
    if set(l5_roles) != set(EXPECTED):
        problems.append(f"L5 Role 목록이 다르다: {sorted(l5_roles)}")
    for k, want in EXPECTED.items():
        want = [{**r, "resourceNames": [am]} if r.get("resourceNames") == ["__AM__"] else r for r in want]
        if k in roles and norm(roles[k].get("rules", [])) != norm(want):
            problems.append(f"{k} 규칙이 승인 범위와 다르다: {roles[k].get('rules')}")
    binds = [d for d in rbac if d["kind"] == "RoleBinding"]
    l5_binds = [b for b in binds if (b["metadata"].get("namespace"), b["roleRef"].get("name")) not in COLLECTOR_ROLES]
    if len(l5_binds) != 2:
        problems.append(f"L5 RoleBinding 이 2개가 아니다: {len(l5_binds)}")
    for b in l5_binds:
        ns, name = b["metadata"].get("namespace"), b["metadata"]["name"]
        ref = b["roleRef"]
        if ref.get("kind") != "Role" or (ns, ref.get("name")) not in EXPECTED:
            problems.append(f"{ns}/{name}: roleRef 가 승인된 Role 이 아니다")
        subj = b.get("subjects", [])
        if subj != [{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": GROUP}]:
            problems.append(f"{ns}/{name}: subject 는 그룹 {GROUP} 하나여야 한다: {subj}")
    # ---------------- Collector
    for k, want in COLLECTOR_ROLES.items():
        if k not in roles:
            problems.append(f"Collector Role 이 없다: {k}")
        elif norm(roles[k].get("rules", [])) != norm(want):
            problems.append(f"Collector {k} 규칙이 코드 호출 목록과 다르다: {roles[k].get('rules')}")
    croles = {d["metadata"]["name"]: d for d in rbac if d["kind"] == "ClusterRole"}
    if set(croles) != set(COLLECTOR_CLUSTER_ROLES):
        problems.append(f"ClusterRole 목록이 다르다(허용: Collector 1개): {sorted(croles)}")
    for n, want in COLLECTOR_CLUSTER_ROLES.items():
        if n in croles and norm(croles[n].get("rules", [])) != norm(want):
            problems.append(f"Collector ClusterRole {n} 규칙이 코드 호출 목록과 다르다: {croles[n].get('rules')}")
    for d in [*[roles[k] for k in COLLECTOR_ROLES if k in roles], *croles.values()]:
        for r in d.get("rules", []):
            bad = FORBIDDEN_VERBS & set(r.get("verbs", []))
            if bad or "secrets" in r.get("resources", []) or "*" in r.get("resources", []):
                problems.append(f"Collector {d['metadata']['name']}: 금지된 동사·리소스 {sorted(bad)} {r.get('resources')}")
    c_binds = [b for b in binds if b not in l5_binds] + [d for d in rbac if d["kind"] == "ClusterRoleBinding"]
    want_refs = {("Role", ns, n) for ns, n in COLLECTOR_ROLES} | {("ClusterRole", None, n) for n in COLLECTOR_CLUSTER_ROLES}
    got_refs = {(b["roleRef"].get("kind"), b["metadata"].get("namespace") if b["kind"] == "RoleBinding" else None, b["roleRef"].get("name")) for b in c_binds}
    if got_refs != want_refs or len(c_binds) != len(want_refs):
        problems.append(f"Collector 바인딩이 다르다: {sorted(got_refs, key=str)}")
    for b in c_binds:
        if b.get("subjects", []) != sa_subject:
            problems.append(f"{b['kind']} {b['metadata']['name']}: subject 는 ServiceAccount {sa_ns}/{sa_name} 하나여야 한다: {b.get('subjects')}")
    problems += recovery_checks(Path(sys.argv[2]), docs, am, sa_ns)
    if problems:
        print("문제:")
        for p in problems:
            print(" -", p)
        return 1
    print(f"RBAC 문제 없음(L5 Role {len(l5_roles)}·RoleBinding {len(l5_binds)}, Alertmanager {am_ns}/{am}; "
          f"Collector Role {len(COLLECTOR_ROLES)}·ClusterRole {len(croles)}·바인딩 {len(c_binds)}, SA {sa_ns}/{sa_name})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
