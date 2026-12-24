"""L6 음성 대조(로컬 전용). 사본에 결함을 하나씩 넣고 시험이 실패하는지 본다. 원본은 바꾸지 않는다.

python terraform/envs/dev/tests/mutate_tf.py <작업 폴더> <렌더링된 k8s YAML>

검출 수단: terraform test(mock), iam_crosscheck.py, rbac_check.py 중 하나라도 실패하면 검출.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent

# (ID, 파일, 바꿀 문자열, 새 문자열, 설명)
TF_MUTANTS = [
    ("T00", "s3.tf", 'bucket = "incidentops-evidence-yh"', 'bucket = "incidentops-evidence-${local.account_id}"', "버킷 이름에 계정 ID"),
    ("T01", "iam_collector.tf", '"${aws_s3_bucket.evidence.arn}/state/open/*",', '"${aws_s3_bucket.evidence.arn}/state/*",', "Collector state 전체 쓰기"),
    ("T02", "iam_collector.tf", "[local.secret_arn.ops_agent_webhook, local.secret_arn.slack_bot]", "[local.secret_arn.ops_agent_webhook, local.secret_arn.slack_bot, local.secret_arn.collector_token]", "Collector 가 collector-token 도 읽음"),
    ("T03", "iam_collector.tf", 'Action = ["s3:GetObject", "s3:PutObject"]', 'Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]', "Collector DeleteObject"),
    ("T04", "iam_collector.tf", 'Action   = ["s3:ListBucket"]\n        Resource = [aws_s3_bucket.evidence.arn]', 'Action   = ["s3:ListBucket"]\n        Resource = ["*"]', "Collector 모든 버킷 목록"),
    ("T04b", "iam_collector.tf", 'Resource = [aws_s3_bucket.evidence.arn]\n      },', 'Resource = [aws_s3_bucket.evidence.arn]\n        Condition = { StringLike = { "s3:prefix" = ["state/open/"] } }\n      },', "Collector ListBucket 에 prefix 조건(없는 키 403 재발)"),
    ("T05", "iam_collector.tf", 'Service = "pods.eks.amazonaws.com"', 'AWS = "*"', "Collector 신뢰 주체 개방"),
    ("T06", "eso_policy.tf", "Resource = [local.secret_arn.collector_token]", "Resource = [local.secret_arn.collector_token, local.secret_arn.ops_agent_webhook]", "ESO 에 웹훅 비밀 추가"),
    ("T07", "references.tf", '${n}-??????"', '${n}*"', "비밀 ARN 접미사 와일드카드"),
    ("T09", "lambda_event_handler.tf", 'agentspace/${var.agent_space_id}"', 'agentspace/*"', "모든 Agent Space"),
    ("T04c", "lambda_event_handler.tf", 'Resource = [aws_s3_bucket.evidence.arn]\n      },', 'Resource = [aws_s3_bucket.evidence.arn]\n        Condition = { StringLike = { "s3:prefix" = ["state/open/"] } }\n      },', "L4 ListBucket 에 prefix 조건(없는 키 403)"),
    ("T04d", "lambda_approval_executor.tf", 'Resource = [aws_s3_bucket.evidence.arn]\n      },', 'Resource = [aws_s3_bucket.evidence.arn]\n        Condition = { StringLike = { "s3:prefix" = ["state/open/"] } }\n      },', "L5 ListBucket 에 prefix 조건(없는 키 403)"),
    ("T09b", "lambda_event_handler.tf", '"aidevops:GetBacklogTask"]', '"aidevops:GetBacklogTask", "aidevops:ListBacklogTasks"]', "L4 불필요한 백로그 목록 권한"),
    ("T09c", "lambda_event_handler.tf", '"aidevops:GetBacklogTask"]', '"aidevops:GetBacklogTask", "aidevops:UpdateBacklogTask"]', "L4 백로그 쓰기 권한"),
    ("T11", "lambda_event_handler.tf", '"${aws_s3_bucket.evidence.arn}/unmatched/*",', '"${aws_s3_bucket.evidence.arn}/unmatched/*",\n          "${aws_s3_bucket.evidence.arn}/actions/*",', "L4 actions/ 쓰기"),
    ("T12", "lambda_approval_executor.tf", 'Principal = { Service = "lambda.amazonaws.com" }', 'Principal = { Service = "lambda.amazonaws.com", AWS = "arn:aws:iam::111122223333:root" }', "L5 신뢰 주체에 계정 추가(Kiro 가 맡을 수 있음)"),
    ("T13", "lambda_approval_executor.tf", 'Action = ["s3:GetObject", "s3:PutObject"]', 'Action = ["s3:*"]', "L5 와일드카드 액션"),
    ("T15", "lambda_approval_executor.tf", '"ec2:UnassignPrivateIpAddresses",\n        ]', '"ec2:UnassignPrivateIpAddresses",\n          "eks:DescribeCluster",\n        ]', "L5 eks 권한"),
    ("T16", "lambda_approval_executor.tf", "maximum_retry_attempts       = 0", "maximum_retry_attempts       = 2", "L5 비동기 재시도"),
    ("T17", "lambda_approval_executor.tf", '"${aws_s3_bucket.evidence.arn}/state/open/*",\n        ]', '"${aws_s3_bucket.evidence.arn}/state/open/*",\n          "${aws_s3_bucket.evidence.arn}/incidents/*",\n        ]', "L5 incidents/ 쓰기"),
    ("T18", "lambda_approval_executor.tf", "  timeout = var.approval_executor_timeout_seconds", "  reserved_concurrent_executions = 0\n  timeout = var.approval_executor_timeout_seconds", "L5 예약 동시성 0(실행 차단)"),
    ("T19", "lambda_approval_executor.tf", "  timeout = var.approval_executor_timeout_seconds", "  reserved_concurrent_executions = 1\n  timeout = var.approval_executor_timeout_seconds", "L5 예약 동시성 다시 설정"),
    ("T20", "variables.tf", "var.approval_executor_stale_seconds >= 2 * var.approval_executor_timeout_seconds &&", "true &&", "선점 만료·제한 시간 관계 검증 제거"),
    # 예전 T21(kiro_instance_id 검증 제거)은 변수가 없어져 K19(L4-Kiro 의존성 제거)로 대체. 자리는 SSM 문서 범위로 쓴다
    ("T22", "variables.tf", "(length(var.approver_slack_user_ids) > 0 && alltrue", "(length(var.approver_slack_user_ids) >= 0 && alltrue", "승인자 없이 L5 활성화"),
    ("T23", "s3.tf", 'prefix = "state/"\n    }\n    noncurrent_version_expiration', 'prefix = "state/"\n    }\n    expiration {\n      days = 30\n    }\n    noncurrent_version_expiration', "state/ 현재 객체 30일 만료"),
    ("T24", "s3.tf", "force_destroy = false", "force_destroy = true", "버킷 강제 삭제"),
    ("T25", "s3.tf", "restrict_public_buckets = true", "restrict_public_buckets = false", "공개 차단 해제"),
    ("T26", "s3.tf", 'Effect    = "Deny"', 'Effect    = "Allow"', "TLS 거부 정책 반전"),
    ("T27", "s3.tf", 'status = "Enabled"\n  }\n}', 'status = "Suspended"\n  }\n}', "버전 관리 중지"),
    ("T28", "network.tf", "  from_port                    = 443\n  to_port                      = 443", "  from_port                    = 0\n  to_port                      = 65535", "클러스터 SG 전체 포트"),
    ("T29", "network.tf", '  ip_protocol       = "tcp"\n  from_port         = 443', '  ip_protocol       = "-1"\n  from_port         = 443', "Lambda SG 모든 프로토콜"),
    ("T32", "variables.tf", 'collector_token   = "incidentops/dev/collector-token"\n    ops_agent_webhook', 'collector_token   = "incidentops/dev/collector-token"\n    ops_agent_webhook', "(대조군: 변화 없음 아님) -> 아래 T32 대신 T33 사용"),
    ("T33", "variables.tf", 'default     = "monitoring"', 'default     = "default"', "Pod Identity 네임스페이스 변경"),
    ("T34", "lambda_approval_executor.tf", '"logs:CreateLogStream", "logs:PutLogEvents"]\n        Resource = ["${aws_cloudwatch_log_group.approval_executor.arn}:*"]', '"logs:CreateLogStream", "logs:PutLogEvents"]\n        Resource = ["*"]', "L5 모든 로그 그룹"),
    # Kiro 호스트(B1, 2026-12-23)
    ("K01", "kiro_host.tf", "associate_public_ip_address = false", "associate_public_ip_address = true", "Kiro 공인 IP"),
    ("K02", "kiro_host.tf", 'http_tokens                 = "required"', 'http_tokens                 = "optional"', "IMDSv1 허용"),
    ("K03", "kiro_host.tf", "http_put_response_hop_limit = 1 ", "http_put_response_hop_limit = 2 ", "IMDS hop 2"),
    ("K04", "kiro_host.tf", "encrypted             = true", "encrypted             = false", "EBS 암호화 끔"),
    ("K05", "kiro_host.tf", "# ---------------------------------------------------------------- EC2", 'resource "aws_vpc_security_group_ingress_rule" "kiro_ssh" {\n  count             = var.enable_kiro_host ? 1 : 0\n  security_group_id = aws_security_group.kiro[0].id\n  cidr_ipv4         = "0.0.0.0/0"\n  ip_protocol       = "tcp"\n  from_port         = 22\n  to_port           = 22\n}\n\n# ---------------------------------------------------------------- EC2', "Kiro SSH 인바운드"),
    ("K06", "kiro_host.tf", 'ip_protocol       = "tcp"\n  from_port         = 443\n  to_port           = 443\n}\n\n# 교차', 'ip_protocol       = "-1"\n}\n\n# 교차', "Kiro 아웃바운드 전체"),
    ("K07", "kiro_host.tf", 'Action = ["s3:GetObject"]', 'Action = ["s3:GetObject", "s3:PutObject"]', "Kiro S3 쓰기"),
    ("K08", "kiro_host.tf", '"${aws_s3_bucket.evidence.arn}/incidents/*",\n        ]', '"${aws_s3_bucket.evidence.arn}/*",\n        ]', "Kiro 버킷 전체 읽기"),
    ("K09", "kiro_host.tf", '        Resource = [local.secret_arn.kiro_slack] # B7 에 kiro_github_app 추가\n      },\n    ]', '        Resource = [local.secret_arn.kiro_slack] # B7 에 kiro_github_app 추가\n      },\n      {\n        Sid      = "Assume"\n        Effect   = "Allow"\n        Action   = ["sts:AssumeRole"]\n        Resource = ["arn:aws:iam::111122223333:role/pg-dev-*"]\n      },\n    ]', "Kiro AssumeRole"),
    ("K10", "kiro_host.tf", "resource \"aws_iam_instance_profile\" \"kiro\" {", 'resource "aws_iam_role_policy_attachment" "kiro_admin" {\n  count      = var.enable_kiro_host ? 1 : 0\n  role       = aws_iam_role.kiro[0].name\n  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n\nresource "aws_iam_instance_profile" "kiro" {', "Kiro 관리자 권한 연결"),
    ("K11", "kiro_host.tf", 'Principal = { Service = "ec2.amazonaws.com" }', 'Principal = { Service = "ec2.amazonaws.com", AWS = "arn:aws:iam::111122223333:root" }', "Kiro 신뢰 주체에 계정"),
    ("K12", "kiro_host.tf", '        Sid      = "ListEvidenceBucket"\n        Effect   = "Allow"\n        Action   = ["s3:ListBucket"]\n        Resource = [aws_s3_bucket.evidence.arn]\n      },', '        Sid      = "ListEvidenceBucket"\n        Effect   = "Allow"\n        Action   = ["s3:ListBucket", "secretsmanager:GetSecretValue"]\n        Resource = [aws_s3_bucket.evidence.arn]\n      },', "ListBucket 문장에 비밀 읽기 섞기(리소스 혼합)"),
    ("K13", "kiro_host.tf", "  subnet_id                   = local.pg_private_subnet_ids[0]", "  subnet_id                   = local.pg_private_subnet_ids[1]\n  key_name                    = \"io-kiro\"", "Kiro 키 페어"),
    ("K14", "kiro_host.tf", 'startswith(data.aws_ami.kiro[0].name, "al2023-ami-2023.")', 'startswith(data.aws_ami.kiro[0].name, "al2023-ami-")', "AMI 검사 약화(minimal 허용)"),
    ("K14b", "kiro_host.tf", 'data.aws_ami.kiro[0].architecture == "x86_64" && ', "", "AMI 아키텍처 검사 제거"),
    ("K15", "kiro_host.tf", "      condition     = self.default_version == self.latest_version", "      condition     = true", "SSM 문서 기본 버전 검사 제거"),
    ("K16", "_kiro_ssm/document.yaml", "    interpolationType: ENV_VAR\n  StateKey:", "  StateKey:", "SSM 매개변수 ENV_VAR 제거(셸 치환)"),
    ("K17", "_kiro_ssm/document.yaml", "- exec /opt/incidentops/bin/io-run", "- exec /opt/incidentops/bin/io-run {{ IncidentId }}", "SSM 명령에 값 끼워 넣기"),
    ("K18", "_kiro_ssm/document.yaml", 'allowedPattern: "^INC-[0-9]{3,12}$"', 'allowedPattern: ".*"', "IncidentId 형식 검사 제거"),
    ("K20", "references.tf", " || var.enable_kiro_host", "", "Kiro 켜도 PG State 안 읽음"),
    # default_version 으로 바꾸는 변이는 postcondition(기본 == 최신) 아래에서 같은 값이라 동등 변이다. 넣지 않는다
    ("K27", "kiro_host.tf", "Resource = [local.secret_arn.kiro_slack]", "Resource = [local.secret_arn.kiro_slack, local.secret_arn.slack_bot]", "Kiro 가 IncidentOps 봇 토큰 읽기"),
    ("K28", "kiro_host.tf", "Resource = [local.secret_arn.kiro_slack]", 'Resource = ["arn:${local.partition}:secretsmanager:${local.region}:${local.account_id}:secret:incidentops/dev/*"]', "Kiro 비밀 와일드카드"),
    ("K30", "kiro_host.tf", 'policy_arn    = "arn:${local.partition}:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"', 'policy_arn    = "arn:${local.partition}:eks::aws:cluster-access-policy/AmazonEKSEditPolicy"', "EKS 쓰기 정책"),
    ("K31", "kiro_host.tf", 'type       = "namespace"\n    namespaces = ["parking-guardian"]', 'type       = "cluster"', "EKS 클러스터 전체 범위"),
    ("K32", "kiro_host.tf", 'namespaces = ["parking-guardian"]', 'namespaces = ["parking-guardian", "kube-system"]', "EKS 다른 네임스페이스"),
    ("K33", "kiro_host.tf", '  type          = "STANDARD"\n', '  type              = "STANDARD"\n  kubernetes_groups = ["system:masters"]\n', "access entry 에 관리자 그룹"),
    ("K22", "variables.tf", '["m7i-flex.large", "m7i-flex.xlarge"]', '["m7i-flex.large", "m7i-flex.xlarge", "m7i.4xlarge"]', "Kiro 타입 제한 완화"),
    # ---- T5/T6: L4·수신기·EventBridge·access entry·Kiro 호출 제거 (2026-12-24)
    ("N01", "lambda_event_handler.tf", 'Resource = ["${aws_s3_bucket.evidence.arn}/incidents/*"]', 'Resource = ["${aws_s3_bucket.evidence.arn}/*"]', "L4 버킷 전체 읽기"),
    ("N02", "lambda_event_handler.tf", 'Resource = ["${aws_s3_bucket.evidence.arn}/actions/threads/*"]', 'Resource = ["${aws_s3_bucket.evidence.arn}/actions/*"]', "L4 실행 기록 쓰기"),
    ("N03", "lambda_event_handler.tf", "        Resource = [local.secret_arn.slack_bot]\n", "        Resource = [local.secret_arn.slack_bot, local.secret_arn.listener_slack]\n", "L4 수신기 비밀 읽기"),
    ("N04", "lambda_event_handler.tf", '        Sid      = "OwnLogs"\n', '        Sid      = "Invoke"\n        Effect   = "Allow"\n        Action   = ["lambda:InvokeFunction"]\n        Resource = ["*"]\n      },\n      {\n        Sid      = "OwnLogs"\n', "L4 에 L5 호출 권한"),
    ("N05", "lambda_event_handler.tf", "  vpc_config {\n    subnet_ids         = local.pg_private_subnet_ids\n    security_group_ids = [aws_security_group.lambda_eks[0].id]\n  }\n", "", "L4 VPC 연결 제거"),
    ("N06", "lambda_event_handler.tf", 'IO_TEST_WORKLOADS     = join(",", var.test_workloads)', 'IO_TEST_WORKLOADS     = "backend"', "L4 시험 workload 고정"),
    ("N07", "lambda_approval_executor.tf", 'IO_TEST_WORKLOADS     = join(",", var.test_workloads)', 'IO_TEST_WORKLOADS     = "web-cache"', "L5 시험 workload 고정"),
    ("N08", "eventbridge.tf", 'var.event_rule_enabled ? "ENABLED" : "DISABLED"', '"ENABLED"', "규칙 항상 활성"),
    ("N09", "variables.tf", '  description = "DevOps Agent 조사 이벤트 규칙을 활성화한다. 기본 false(규칙은 만들되 DISABLED)."\n  type        = bool\n  default     = false', '  description = "DevOps Agent 조사 이벤트 규칙을 활성화한다. 기본 false(규칙은 만들되 DISABLED)."\n  type        = bool\n  default     = true', "규칙 기본 활성"),
    ("N10", "eventbridge.tf", '    detail      = { metadata = { agent_space_id = [var.agent_space_id] } }\n', "", "다른 Agent Space 이벤트 수신"),
    ("N11", "eventbridge.tf", '  source_arn    = aws_cloudwatch_event_rule.investigation[0].arn\n', "", "모든 규칙이 L4 호출"),
    ("N12", "eks_access.tf", 'kubernetes_groups = ["incidentops-event-handler"]', 'kubernetes_groups = ["incidentops-approval-executor"]', "L4 가 L5 삭제 그룹"),
    ("N13", "eks_access.tf", 'kubernetes_groups = ["incidentops-event-handler"]', 'kubernetes_groups = ["system:masters"]', "L4 관리자 그룹"),
    ("N14", "network.tf", '  from_port         = 443\n  to_port           = 443\n}\n\n# 교차', '  from_port         = 0\n  to_port           = 65535\n}\n\n# 교차', "Lambda SG 모든 TCP 로 나감"),
    ("N15", "network.tf", "  referenced_security_group_id = aws_security_group.lambda_eks[0].id\n", '  cidr_ipv4                    = "0.0.0.0/0"\n', "클러스터 SG 를 전체에 개방"),
    ("N16", "network.tf", "# 교차 소유: 규칙은 TF-IO", 'resource "aws_vpc_security_group_ingress_rule" "lambda_in" {\n  count             = local.need_lambda_sg ? 1 : 0\n  security_group_id = aws_security_group.lambda_eks[0].id\n  cidr_ipv4         = "0.0.0.0/0"\n  ip_protocol       = "-1"\n}\n\n# 교차 소유: 규칙은 TF-IO', "Lambda SG 인바운드"),
    ("N17", "listener.tf", '        Action = ["s3:GetObject"]\n        Resource = [\n          "${aws_s3_bucket.evidence.arn}/state/open/*",', '        Action = ["s3:GetObject", "s3:PutObject"]\n        Resource = [\n          "${aws_s3_bucket.evidence.arn}/state/open/*",', "수신기 상태 쓰기"),
    ("N18", "listener.tf", 'Resource = ["${aws_s3_bucket.evidence.arn}/actions/listener/*"]', 'Resource = ["${aws_s3_bucket.evidence.arn}/actions/*"]', "수신기 실행 기록 쓰기"),
    ("N19", "listener.tf", "Resource = [local.secret_arn.listener_slack]", "Resource = [local.secret_arn.listener_slack, local.secret_arn.slack_bot]", "수신기 다른 비밀"),
    ("N20", "listener.tf", "function:${local.approval_executor_name}\"]", "function:*\"]", "수신기 모든 Lambda 호출"),
    ("N21", "listener.tf", 'Action   = ["lambda:InvokeFunction"]', 'Action   = ["lambda:InvokeFunction", "lambda:UpdateFunctionCode"]', "수신기 L5 코드 수정"),
    ("N22", "listener.tf", 'Principal = { Service = "pods.eks.amazonaws.com" }', 'Principal = { Service = "ec2.amazonaws.com" }', "수신기 신뢰 주체"),
    ("N23", "listener.tf", 'namespace       = "monitoring"', 'namespace       = "default"', "Pod Identity 네임스페이스"),
    ("N24", "listener.tf", '  image_tag_mutability = "IMMUTABLE"', '  image_tag_mutability = "MUTABLE"', "수신기 이미지 태그 덮어쓰기"),
    ("N25", "variables.tf", "    condition     = !var.enable_listener || var.enable_approval_executor\n", "    condition     = true\n", "L5 없이 수신기"),
    ("N26", "variables.tf", ' && !contains(["backend", "frontend", "inference-worker", "relay"], w)', "", "시험 workload 에 실제 서비스"),
    ("N27", "kiro_host.tf", '      {\n        Sid      = "ReadOwnSecrets"', '      {\n        Sid      = "CallApprovalExecutorOnly"\n        Effect   = "Allow"\n        Action   = ["lambda:InvokeFunction"]\n        Resource = ["arn:${local.partition}:lambda:${local.region}:${local.account_id}:function:${local.approval_executor_name}"]\n      },\n      {\n        Sid      = "ReadOwnSecrets"', "Kiro 의 L5 호출 권한 부활"),
    ("N28", "lambda_approval_executor.tf", "Resource = [local.secret_arn.slack_bot]", "Resource = [local.secret_arn.slack_bot, local.secret_arn.listener_slack]", "L5 수신기 비밀 읽기"),
    ("N29", "references.tf", " || var.enable_listener", "", "수신기 켜도 PG State 안 읽음"),
    ("T35", "outputs.tf", 'value       = "incidentops-approval-executor"', 'value       = "incidentops-approver"', "access entry 그룹과 RBAC 불일치"),
]
TF_MUTANTS = [m for m in TF_MUTANTS if m[0] != "T32"]

def _role(docs, ns, name):
    return next(d for d in docs if d["kind"] == "Role" and d["metadata"].get("namespace") == ns and d["metadata"]["name"] == name)


def _r01(docs): _role(docs, "parking-guardian", "incidentops-approval-executor")["rules"][0]["verbs"].append("patch")
def _r02(docs): _role(docs, "parking-guardian", "incidentops-approval-executor")["rules"][1]["verbs"].append("delete")
def _r03(docs): _role(docs, "monitoring", "incidentops-alertmanager-read")["rules"][0].pop("resourceNames")
def _r04(docs): _role(docs, "monitoring", "incidentops-alertmanager-read")["kind"] = "ClusterRole"
def _r05(docs): next(d for d in docs if d["kind"] == "RoleBinding")["subjects"][0]["name"] = "system:authenticated"
def _r06(docs): _role(docs, "parking-guardian", "incidentops-approval-executor")["rules"][0]["resources"].append("secrets")
def _r07(docs): _role(docs, "monitoring", "incidentops-alertmanager-read")["rules"][0]["resourceNames"] = ["monitoring-prometheus:9090"]
def _r08(docs): docs.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                             "metadata": {"name": "extra", "namespace": "kube-system", "labels": {"app.kubernetes.io/part-of": "incidentops"}},
                             "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
                             "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "incidentops-approval-executor"}]})


def _q01(docs): _role(docs, "parking-guardian", "incidentops-event-handler-read")["rules"][0]["verbs"].append("delete")
def _q02(docs): _role(docs, "parking-guardian", "incidentops-event-handler-read")["rules"][0]["resources"].append("secrets")
def _q03(docs): _role(docs, "parking-guardian", "incidentops-event-handler-read")["kind"] = "ClusterRole"
def _q04(docs): next(d for d in docs if d["kind"] == "RoleBinding")["subjects"][0]["name"] = "system:authenticated"
def _q05(docs): next(d for d in docs if d["kind"] == "RoleBinding" and d["metadata"]["namespace"] == "monitoring")["roleRef"]["name"] = "incidentops-approval-executor"
def _q06(docs): next(d for d in docs if d["kind"] == "ServiceAccount")["automountServiceAccountToken"] = True
def _q07(docs): next(d for d in docs if d["kind"] == "Deployment")["spec"]["template"]["spec"]["serviceAccountName"] = "default"
def _q08(docs): next(d for d in docs if d["kind"] == "ConfigMap")["data"]["IO_APPROVER_FUNCTION"] = "incidentops-dev-event-handler"
def _q09(docs): docs.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                             "metadata": {"name": "x", "namespace": "parking-guardian", "labels": {"app.kubernetes.io/part-of": "incidentops"}},
                             "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "incidentops-approval-executor"},
                             "subjects": [{"kind": "ServiceAccount", "name": "incidentops-listener", "namespace": "monitoring"}]})


RECOVERY_MUTANTS = [
    ("Q01", _q01, "L4 pods delete"), ("Q02", _q02, "L4 secrets"), ("Q03", _q03, "L4 ClusterRole"), ("Q04", _q04, "모든 인증 사용자"),
    ("Q05", _q05, "L4 를 다른 Role 에"), ("Q06", _q06, "수신기 API 토큰"), ("Q07", _q07, "수신기 SA 변경"), ("Q08", _q08, "수신기 호출 대상 변경"),
    ("Q09", _q09, "수신기에 RBAC 부여"),
]


RBAC_MUTANTS = [
    ("R01", _r01, "pods patch 추가"),
    ("R02", _r02, "deployments delete"),
    ("R03", _r03, "Alertmanager resourceNames 제거(모든 서비스 프록시)"),
    ("R04", _r04, "ClusterRole 로 확대"),
    ("R05", _r05, "모든 인증 사용자에게 바인딩"),
    ("R06", _r06, "secrets 접근"),
    ("R07", _r07, "다른 서비스 프록시(Prometheus)"),
    ("R08", _r08, "cluster-admin 바인딩 추가"),
]


DOC_REL = '"${path.module}/../../../kiro/ssm/document.yaml"'


def prepare_copy(dst: Path) -> None:
    """사본은 저장소 밖에 있으므로 SSM 문서 상대 경로를 사본 안의 복사본(_kiro_ssm/)으로 바꾼다. 문서 변이도 이 복사본에 넣는다."""
    shutil.copytree(SRC, dst, ignore=shutil.ignore_patterns("terraform.tfstate*", ".terraform"))
    (dst / "_kiro_ssm").mkdir()
    shutil.copy(SRC.parents[2] / "kiro" / "ssm" / "document.yaml", dst / "_kiro_ssm" / "document.yaml")
    for rel in ("kiro_host.tf", "tests/main.tftest.hcl"):
        f = dst / rel
        t = f.read_text(encoding="utf-8")
        assert DOC_REL in t, rel
        f.write_text(t.replace(DOC_REL, '"${path.module}/_kiro_ssm/document.yaml"'), encoding="utf-8", newline="\n")


def run(cmd, cwd, env=None) -> int:
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def main() -> int:
    work = Path(sys.argv[1])
    rendered = Path(sys.argv[2])
    recovery = Path(sys.argv[3])
    only = set(sys.argv[4].split(",")) if len(sys.argv) > 4 else None
    results = []
    base = work / "BASE"
    if base.exists():
        shutil.rmtree(base)
    prepare_copy(base)
    benv = {**os.environ, "IO_TF_DIR": str(base)}
    if (run(["terraform", "test", "-no-color"], base, {**benv, "TF_DATA_DIR": str(SRC / ".terraform")}) != 0
            or run([sys.executable, str(HERE / "iam_crosscheck.py")], base, benv) != 0):
        print("기준선(변이 없음) 사본이 실패한다: 검출 결과를 믿을 수 없다")
        return 2
    shutil.rmtree(base, ignore_errors=True)
    print("기준선 통과", flush=True)
    def one(spec):
        mid, fname, old, new, desc = spec
        dst = work / mid
        if dst.exists():
            shutil.rmtree(dst)
        prepare_copy(dst)
        f = dst / fname
        text = f.read_text(encoding="utf-8")
        if text.count(old) != 1:
            return (mid, desc, "적용 실패(문자열 없음)")
        f.write_text(text.replace(old, new), encoding="utf-8", newline="\n")
        env = {**os.environ, "IO_TF_DIR": str(dst)}
        caught = []
        # 프로바이더는 원본 .terraform 을 쓴다(사본마다 수백 MB 를 복사하지 않는다)
        if run(["terraform", "test", "-no-color"], dst, {**env, "TF_DATA_DIR": str(SRC / ".terraform")}) != 0:
            caught.append("tftest")
        if run([sys.executable, str(HERE / "iam_crosscheck.py")], dst, env) != 0:
            caught.append("crosscheck")
        if run([sys.executable, str(HERE / "rbac_check.py"), str(rendered), str(recovery)], dst, env) != 0:
            caught.append("rbac")
        shutil.rmtree(dst, ignore_errors=True)
        return (mid, desc, "검출(" + ",".join(caught) + ")" if caught else "미검출")

    with ThreadPoolExecutor(4) as ex:
        for res in ex.map(one, [m for m in TF_MUTANTS if not only or m[0] in only]):
            results.append(res)
            print(res, flush=True)
    import yaml
    for mid, fn, desc in RBAC_MUTANTS:
        docs = [d for d in yaml.safe_load_all(rendered.read_text(encoding="utf-8")) if d]
        fn(docs)
        m = work / f"{mid}.yaml"
        m.write_text(yaml.safe_dump_all(docs, allow_unicode=True), encoding="utf-8", newline="\n")
        rc = run([sys.executable, str(HERE / "rbac_check.py"), str(m), str(recovery)], work)
        results.append((mid, desc, "검출(rbac)" if rc != 0 else "미검출"))
        print(results[-1], flush=True)
    for mid, fn, desc in RECOVERY_MUTANTS:
        docs = [d for d in yaml.safe_load_all(recovery.read_text(encoding="utf-8")) if d]
        fn(docs)
        m = work / f"{mid}.yaml"
        m.write_text(yaml.safe_dump_all(docs, allow_unicode=True), encoding="utf-8", newline="\n")
        rc = run([sys.executable, str(HERE / "rbac_check.py"), str(rendered), str(m)], work)
        results.append((mid, desc, "검출(rbac)" if rc != 0 else "미검출"))
        print(results[-1], flush=True)
    print()
    missed = [r for r in results if not r[2].startswith("검출")]
    print(f"총 {len(results)}, 검출 {len(results) - len(missed)}, 미검출·실패 {len(missed)}")
    for r in missed:
        print(" -", r)
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
