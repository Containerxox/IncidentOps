# L6 Terraform 시험(로컬 전용, Git 제외). AWS 자격 증명과 AWS 호출 없이 실행한다.
#   terraform init -backend=false && terraform test
# mock_provider: aws 리소스·데이터는 가짜 값으로 "apply" 한다(실제 리소스를 만들지 않는다).
# PG remote state 는 override_data 로 대체한다(PG State 버킷을 읽지 않는다).

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333", arn = "arn:aws:iam::111122223333:user/tester" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_iam_role" {
    defaults = { name = "pg-dev-eso", arn = "arn:aws:iam::111122223333:role/pg-dev-eso" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::incidentops-evidence-yh", bucket = "incidentops-evidence-yh", id = "incidentops-evidence-yh" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:ap-northeast-2:111122223333:log-group:/mock" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/mock" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:ap-northeast-2:111122223333:function:mock" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:ap-northeast-2:111122223333:rule/mock" }
  }
  mock_resource "aws_security_group" {
    defaults = { id = "sg-0aaaaaaaaaaaaaaaa" }
  }
  # Kiro 호스트(kiro_host.tf)
  mock_data "aws_ami" {
    defaults = { architecture = "x86_64", name = "al2023-ami-2023.9.20261201.0-kernel-6.12-x86_64", owner_id = "137112412989" }
  }
  mock_data "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore" }
  }
  mock_resource "aws_instance" {
    # key_name·user_data 는 설정하지 않으면 provider 가 채우는 값이다. 가짜 값 대신 빈 값을 넣어, 설정에 값이 들어가면 시험이 잡게 한다
    defaults = { id = "i-0kiro0000000000001", arn = "arn:aws:ec2:ap-northeast-2:111122223333:instance/i-0kiro0000000000001", key_name = "", user_data = "", user_data_base64 = "" }
  }
  mock_resource "aws_ssm_document" {
    defaults = { default_version = "1", latest_version = "1", arn = "arn:aws:ssm:ap-northeast-2:111122223333:document/incidentops-dev-kiro-run" }
  }
  mock_resource "aws_iam_instance_profile" {
    defaults = { arn = "arn:aws:iam::111122223333:instance-profile/incidentops-dev-kiro" }
  }
}

override_data {
  target = data.terraform_remote_state.network[0]
  values = {
    outputs = {
      vpc_id                 = "vpc-0bbbbbbbbbbbbbbbb"
      private_app_subnet_ids = ["subnet-0aaaaaaaaaaaaaaa1", "subnet-0aaaaaaaaaaaaaaa2"]
    }
  }
}

override_data {
  target = data.terraform_remote_state.cluster[0]
  values = {
    outputs = {
      cluster_name                       = "pg-dev"
      cluster_endpoint                   = "https://ABCDEF.gr7.ap-northeast-2.eks.amazonaws.com"
      cluster_certificate_authority_data = "LS0tLS1CRUdJTg=="
      cluster_security_group_id          = "sg-0cccccccccccccccc"
    }
  }
}

variables {
  aws_region         = "ap-northeast-2"
  pg_project_name    = "parking-guardian"
  lambda_package_dir = "tests/fixtures"

  # 수동 구성 입력(켜는 시험에서 쓴다. 끈 상태에서는 쓰이지 않는다)
  slack_channel_id        = "C0123456789"
  agent_space_id          = "as-1234abcd"
  kiro_ami_id             = "ami-0123456789abcdef0"
  approver_slack_user_ids = ["U0123456789"]
  approval_bot_id         = "B0123456789"

  # 로컬 terraform.tfvars 가 시험에 섞이지 않게 스위치를 코드 기본값으로 고정한다(각 run 이 필요한 것만 켠다)
  enable_collector         = false
  enable_event_handler     = false
  enable_approval_executor = false
  enable_kiro_host         = false
  enable_listener          = false
  event_rule_enabled       = false
  test_workloads           = []
}

# ------------------------------------------------------------------ 1. 모두 끈 상태: 버킷과 로그 그룹만, PG State 를 읽지 않는다
run "disabled_keeps_only_bucket_and_logs" {
  command = apply

  # 끈 상태를 명시한다: 지정하지 않으면 로컬 terraform.tfvars(실제 Dev 는 2026-12-23 부터 enable_collector = true)를 읽는다
  variables {
    enable_collector         = false
    enable_event_handler     = false
    enable_approval_executor = false
    enable_kiro_host         = false
    enable_listener          = false
  }

  assert {
    condition     = length(aws_instance.kiro) + length(aws_iam_role.kiro) + length(aws_security_group.kiro) + length(aws_vpc_security_group_ingress_rule.cluster_from_kiro) + length(aws_ssm_document.kiro_run) + length(data.aws_ami.kiro) + length(aws_eks_access_entry.kiro) + length(aws_eks_access_policy_association.kiro_view) == 0
    error_message = "Kiro 호스트를 끄면 Kiro 리소스가 없어야 한다"
  }
  assert {
    condition     = length(data.terraform_remote_state.network) == 0 && length(data.terraform_remote_state.cluster) == 0 && length(data.aws_iam_role.eso) == 0
    error_message = "구성 요소를 모두 끄면 PG State·ESO 역할을 읽지 않아야 한다"
  }
  assert {
    condition     = length(aws_iam_role.collector) + length(aws_lambda_function.event_handler) + length(aws_lambda_function.approval_executor) + length(aws_iam_role_policy.eso_collector_token) + length(aws_vpc_security_group_ingress_rule.cluster_from_lambda) + length(aws_security_group.lambda_eks) + length(aws_cloudwatch_event_rule.investigation) + length(aws_lambda_permission.investigation) + length(aws_eks_access_entry.event_handler) + length(aws_eks_access_entry.approval_executor) + length(aws_iam_role.listener) + length(aws_eks_pod_identity_association.listener) == 0
    error_message = "끈 구성 요소의 리소스가 남아 있다"
  }
  assert {
    condition     = aws_s3_bucket.evidence.bucket == "incidentops-evidence-yh" # 계정 ID 가 들어가면 증거 경로가 마스킹으로 깨진다
    error_message = "증거 버킷 이름이 다르다"
  }
  assert {
    condition     = aws_s3_bucket.evidence.force_destroy == false
    error_message = "증거 버킷은 force_destroy 가 false 여야 한다"
  }
}

# ------------------------------------------------------------------ 2. 버킷 보안·보존
run "bucket_security_and_retention" {
  command = apply

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.evidence.block_public_acls,
      aws_s3_bucket_public_access_block.evidence.block_public_policy,
      aws_s3_bucket_public_access_block.evidence.ignore_public_acls,
      aws_s3_bucket_public_access_block.evidence.restrict_public_buckets,
    ])
    error_message = "공개 차단 4종이 모두 켜져 있어야 한다"
  }
  assert {
    condition     = aws_s3_bucket_versioning.evidence.versioning_configuration[0].status == "Enabled"
    error_message = "버전 관리가 켜져 있어야 한다"
  }
  assert {
    condition     = one([for r in aws_s3_bucket_server_side_encryption_configuration.evidence.rule : r.apply_server_side_encryption_by_default[0].sse_algorithm]) == "AES256"
    error_message = "SSE-S3 여야 한다"
  }
  assert {
    condition     = jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[0].Effect == "Deny" && jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[0].Condition.Bool["aws:SecureTransport"] == "false"
    error_message = "TLS 가 아닌 요청을 거부해야 한다"
  }
  # state/·actions/ 현재 객체는 만료되면 안 된다(사건 번호·1회 실행 기록)
  assert {
    condition = alltrue([
      for r in aws_s3_bucket_lifecycle_configuration.evidence.rule :
      length(r.expiration) == 0 if contains(["state/", "actions/"], try(r.filter[0].prefix, ""))
    ])
    error_message = "state/·actions/ 에 현재 객체 만료 규칙이 있으면 안 된다"
  }
  assert {
    condition     = length([for r in aws_s3_bucket_lifecycle_configuration.evidence.rule : r if try(r.filter[0].prefix, "") == "" && length(r.expiration) > 0]) == 0
    error_message = "버킷 전체(prefix 없음)에 만료 규칙이 있으면 안 된다"
  }
  assert {
    condition = alltrue([
      for r in aws_s3_bucket_lifecycle_configuration.evidence.rule :
      r.expiration[0].days == 180 if contains(["incidents/", "unmatched/"], try(r.filter[0].prefix, ""))
    ])
    error_message = "incidents/·unmatched/ 는 180일 만료"
  }
}

# ------------------------------------------------------------------ 3. 모두 켠 상태: 권한 범위
run "all_enabled_policies" {
  command = apply

  variables {
    enable_collector         = true
    enable_event_handler     = true
    enable_approval_executor = true
    enable_kiro_host         = true
    enable_listener          = true
  }

  assert {
    condition     = aws_ecr_repository.listener.image_tag_mutability == "IMMUTABLE"
    error_message = "수신기 이미지 태그는 덮어쓸 수 없다"
  }

  # --- Collector
  assert {
    condition = toset(flatten([for s in jsondecode(aws_iam_role_policy.collector[0].policy).Statement : s.Action])) == toset([
      "s3:GetObject", "s3:PutObject", "s3:ListBucket", "logs:PutLogEvents", "secretsmanager:GetSecretValue",
    ])
    error_message = "Collector 액션 목록이 다르다"
  }
  assert {
    condition = toset(flatten([for s in jsondecode(aws_iam_role_policy.collector[0].policy).Statement : s.Resource if s.Sid == "EvidenceObjects"])) == toset([
      "arn:aws:s3:::incidentops-evidence-yh/state/counter.json",
      "arn:aws:s3:::incidentops-evidence-yh/state/open/*",
      "arn:aws:s3:::incidentops-evidence-yh/incidents/*",
    ])
    error_message = "Collector S3 범위가 다르다(state 전체 쓰기 금지)"
  }
  assert {
    # 없는 키 GetObject 가 404 가 되도록 조건 없는 ListBucket, 대상은 증거 버킷 하나(2026-12-23 E5 503 대응, V55)
    condition = alltrue([for s in jsondecode(aws_iam_role_policy.collector[0].policy).Statement :
      (s.Resource == ["arn:aws:s3:::incidentops-evidence-yh"] && lookup(s, "Condition", null) == null) if contains(flatten([s.Action]), "s3:ListBucket")
    ]) && length([for s in jsondecode(aws_iam_role_policy.collector[0].policy).Statement : s if contains(flatten([s.Action]), "s3:ListBucket")]) == 1
    error_message = "Collector ListBucket 은 증거 버킷 하나에 조건 없이 한 번만 허용해야 한다"
  }
  assert {
    condition = toset(flatten([for s in jsondecode(aws_iam_role_policy.collector[0].policy).Statement : s.Resource if s.Sid == "ReadOwnSecrets"])) == toset([
      "arn:aws:secretsmanager:ap-northeast-2:111122223333:secret:incidentops/dev/ops-agent-webhook-??????",
      "arn:aws:secretsmanager:ap-northeast-2:111122223333:secret:incidentops/dev/slack-bot-??????",
    ])
    error_message = "Collector 비밀은 웹훅·Slack 봇 두 개뿐이어야 한다(collector-token 은 ESO)"
  }
  assert {
    condition     = jsondecode(aws_iam_role.collector[0].assume_role_policy).Statement[0].Principal.Service == "pods.eks.amazonaws.com"
    error_message = "Collector 신뢰 주체는 Pod Identity 여야 한다"
  }
  assert {
    condition     = aws_eks_pod_identity_association.collector[0].cluster_name == "pg-dev" && aws_eks_pod_identity_association.collector[0].namespace == "monitoring" && aws_eks_pod_identity_association.collector[0].service_account == "incidentops-collector"
    error_message = "Pod Identity 연결 대상이 다르다"
  }

  # --- ESO 교차 관리
  assert {
    condition     = aws_iam_role_policy.eso_collector_token[0].name == "incidentops-collector-token-read" && aws_iam_role_policy.eso_collector_token[0].role == "pg-dev-eso"
    error_message = "ESO 인라인 정책 이름·대상이 다르다"
  }
  assert {
    condition = flatten([for s in jsondecode(aws_iam_role_policy.eso_collector_token[0].policy).Statement : s.Resource]) == [
      "arn:aws:secretsmanager:ap-northeast-2:111122223333:secret:incidentops/dev/collector-token-??????",
    ]
    error_message = "ESO 정책은 collector-token 하나만 허용해야 한다"
  }

  # --- L4
  assert {
    condition = toset(flatten([for s in jsondecode(aws_iam_role_policy.event_handler[0].policy).Statement : s.Action])) == toset([
      "aidevops:ListJournalRecords", "aidevops:GetBacklogTask", "s3:GetObject", "s3:PutObject", "s3:ListBucket",
      "secretsmanager:GetSecretValue", "logs:CreateLogStream", "logs:PutLogEvents",
      "ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets", "ec2:DeleteNetworkInterface",
      "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses",
    ])
    error_message = "L4 액션 목록이 다르다(lambda·ssm·eks 권한 금지)"
  }
  assert {
    condition = { for s in jsondecode(aws_iam_role_policy.event_handler[0].policy).Statement : s.Sid => toset(s.Resource) if contains(["StateAndUnmatched", "WriteAgentSummary", "ReadEvidence", "WriteThreadIndex", "ReadSlackToken"], s.Sid) } == {
      StateAndUnmatched = toset(["arn:aws:s3:::incidentops-evidence-yh/state/open/*", "arn:aws:s3:::incidentops-evidence-yh/unmatched/*"])
      WriteAgentSummary = toset(["arn:aws:s3:::incidentops-evidence-yh/incidents/*/agent/*"])
      ReadEvidence      = toset(["arn:aws:s3:::incidentops-evidence-yh/incidents/*"])
      WriteThreadIndex  = toset(["arn:aws:s3:::incidentops-evidence-yh/actions/threads/*"])
      ReadSlackToken    = toset(["arn:aws:secretsmanager:ap-northeast-2:111122223333:secret:incidentops/dev/slack-bot-??????"])
    }
    error_message = "L4 리소스 범위가 다르다(actions 는 threads 쓰기만, 비밀은 Slack 봇 하나)"
  }
  assert {
    condition     = flatten([for s in jsondecode(aws_iam_role_policy.event_handler[0].policy).Statement : s.Resource if s.Sid == "ReadInvestigationSummary"]) == ["arn:aws:aidevops:ap-northeast-2:111122223333:agentspace/as-1234abcd"]
    error_message = "ListJournalRecords 는 지정 Agent Space 하나"
  }
  assert {
    # GetBacklogTask(reference 매칭, R1)는 ListJournalRecords 와 같은 문장·같은 Agent Space 하나. 다른 aidevops 액션 금지
    condition = alltrue([for s in jsondecode(aws_iam_role_policy.event_handler[0].policy).Statement :
      s.Resource == ["arn:aws:aidevops:ap-northeast-2:111122223333:agentspace/as-1234abcd"] if length([for a in flatten([s.Action]) : a if startswith(a, "aidevops:")]) > 0
    ]) && toset([for a in flatten([for s in jsondecode(aws_iam_role_policy.event_handler[0].policy).Statement : s.Action]) : a if startswith(a, "aidevops:")]) == toset(["aidevops:ListJournalRecords", "aidevops:GetBacklogTask"])
    error_message = "L4 aidevops 권한은 ListJournalRecords·GetBacklogTask 를 지정 Agent Space 하나에만"
  }
  assert {
    condition = alltrue([for s in jsondecode(aws_iam_role_policy.event_handler[0].policy).Statement :
      (s.Resource == ["arn:aws:s3:::incidentops-evidence-yh"] && lookup(s, "Condition", null) == null) if contains(flatten([s.Action]), "s3:ListBucket")
    ]) && length([for s in jsondecode(aws_iam_role_policy.event_handler[0].policy).Statement : s if contains(flatten([s.Action]), "s3:ListBucket")]) == 1
    error_message = "L4 ListBucket 은 증거 버킷 하나에 조건 없이 한 번만(없는 키 404)"
  }
  assert {
    condition = (
      toset(aws_lambda_function.event_handler[0].vpc_config[0].subnet_ids) == toset(["subnet-0aaaaaaaaaaaaaaa1", "subnet-0aaaaaaaaaaaaaaa2"]) &&
      toset(aws_lambda_function.event_handler[0].vpc_config[0].security_group_ids) == toset(["sg-0aaaaaaaaaaaaaaaa"]) &&
      aws_lambda_function.event_handler[0].timeout == 120
    )
    error_message = "L4 는 PG private_app 서브넷과 공용 Lambda SG 에 연결, 제한 시간 120초"
  }
  assert {
    condition = (
      aws_lambda_function.event_handler[0].environment[0].variables.IO_APPROVAL_BOT_ID == "B0123456789" &&
      aws_lambda_function.event_handler[0].environment[0].variables.IO_TEST_WORKLOADS == "" &&
      aws_lambda_function.event_handler[0].environment[0].variables.IO_EKS_CLUSTER == "pg-dev" &&
      length([for k in keys(aws_lambda_function.event_handler[0].environment[0].variables) : k if strcontains(k, "KIRO") || strcontains(k, "SSM") || strcontains(k, "APPROVER_FUNCTION")]) == 0
    )
    error_message = "L4 환경변수(시험 workload 기본 빈 값, Kiro·L5 호출 설정 없음)"
  }
  assert {
    condition     = aws_cloudwatch_event_rule.investigation[0].state == "DISABLED" && jsondecode(aws_cloudwatch_event_rule.investigation[0].event_pattern).source == ["aws.aidevops"] && jsondecode(aws_cloudwatch_event_rule.investigation[0].event_pattern).detail.metadata.agent_space_id == ["as-1234abcd"]
    error_message = "EventBridge 규칙은 기본 비활성, 지정 Agent Space 의 aws.aidevops 만"
  }
  assert {
    condition     = aws_lambda_permission.investigation[0].principal == "events.amazonaws.com" && aws_lambda_permission.investigation[0].source_arn == aws_cloudwatch_event_rule.investigation[0].arn
    error_message = "L4 호출 권한은 이 규칙 하나"
  }
  assert {
    condition = (
      toset(aws_eks_access_entry.event_handler[0].kubernetes_groups) == toset(["incidentops-event-handler"]) &&
      toset(aws_eks_access_entry.approval_executor[0].kubernetes_groups) == toset([output.approval_executor_k8s_group]) &&
      output.event_handler_k8s_group == "incidentops-event-handler"
    )
    error_message = "L4·L5 access entry 그룹이 서로 분리돼야 한다"
  }
  # --- 승인 수신기
  assert {
    condition = { for s in jsondecode(aws_iam_role_policy.listener[0].policy).Statement : s.Sid => [toset(s.Action), toset(s.Resource)] } == {
      ReadStateAndRecords      = [toset(["s3:GetObject"]), toset(["arn:aws:s3:::incidentops-evidence-yh/state/open/*", "arn:aws:s3:::incidentops-evidence-yh/actions/listener/*"])]
      WriteRecords             = [toset(["s3:PutObject"]), toset(["arn:aws:s3:::incidentops-evidence-yh/actions/listener/*"])]
      ListEvidenceBucket       = [toset(["s3:ListBucket"]), toset(["arn:aws:s3:::incidentops-evidence-yh"])]
      ReadOwnSecrets           = [toset(["secretsmanager:GetSecretValue"]), toset(["arn:aws:secretsmanager:ap-northeast-2:111122223333:secret:incidentops/dev/listener-slack-??????"])]
      CallApprovalExecutorOnly = [toset(["lambda:InvokeFunction"]), toset(["arn:aws:lambda:ap-northeast-2:111122223333:function:incidentops-dev-approval-executor"])]
    }
    error_message = "수신기 권한은 상태 읽기·처리 기록·자기 비밀·L5 호출뿐"
  }
  assert {
    condition     = jsondecode(aws_iam_role.listener[0].assume_role_policy).Statement[0].Principal.Service == "pods.eks.amazonaws.com" && aws_eks_pod_identity_association.listener[0].namespace == "monitoring" && aws_eks_pod_identity_association.listener[0].service_account == "incidentops-listener"
    error_message = "수신기 Pod Identity 대상"
  }
  assert {
    condition     = aws_lambda_function.event_handler[0].runtime == "python3.14" && aws_lambda_function.event_handler[0].architectures == tolist(["x86_64"])
    error_message = "L4 런타임·아키텍처"
  }

  # --- L5
  assert {
    condition = alltrue([for s in jsondecode(aws_iam_role_policy.approval_executor[0].policy).Statement :
      (s.Resource == ["arn:aws:s3:::incidentops-evidence-yh"] && lookup(s, "Condition", null) == null) if contains(flatten([s.Action]), "s3:ListBucket")
    ]) && length([for s in jsondecode(aws_iam_role_policy.approval_executor[0].policy).Statement : s if contains(flatten([s.Action]), "s3:ListBucket")]) == 1
    error_message = "L5 ListBucket 은 증거 버킷 하나에 조건 없이 한 번만(없는 키 404)"
  }
  assert {
    condition = toset(flatten([for s in jsondecode(aws_iam_role_policy.approval_executor[0].policy).Statement : s.Action])) == toset([
      "s3:GetObject", "s3:PutObject", "s3:ListBucket", "secretsmanager:GetSecretValue", "logs:CreateLogStream", "logs:PutLogEvents",
      "ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets", "ec2:DeleteNetworkInterface",
      "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses",
    ])
    error_message = "L5 액션 목록이 다르다(eks·sts·lambda 권한 금지)"
  }
  assert {
    condition = toset(flatten([for s in jsondecode(aws_iam_role_policy.approval_executor[0].policy).Statement : s.Resource if s.Sid == "ReadOwnSecrets"])) == toset([
      "arn:aws:secretsmanager:ap-northeast-2:111122223333:secret:incidentops/dev/slack-bot-??????",
    ])
    error_message = "L5 비밀은 Slack 봇 하나뿐"
  }
  # Resource "*" 는 VPC ENI 문장 하나뿐(모든 역할)
  assert {
    condition = length(flatten([
      for p in [aws_iam_role_policy.collector[0].policy, aws_iam_role_policy.event_handler[0].policy, aws_iam_role_policy.approval_executor[0].policy, aws_iam_role_policy.eso_collector_token[0].policy, aws_iam_role_policy.listener[0].policy] :
      [for s in jsondecode(p).Statement : s.Sid if contains(s.Resource, "*")]
    ])) == 2
    error_message = "Resource \"*\" 는 L4·L5 의 VpcNetworkInterfaces 만 허용"
  }
  assert {
    condition = alltrue(flatten([
      for p in [aws_iam_role_policy.collector[0].policy, aws_iam_role_policy.event_handler[0].policy, aws_iam_role_policy.approval_executor[0].policy, aws_iam_role_policy.eso_collector_token[0].policy, aws_iam_role_policy.listener[0].policy] :
      [for s in jsondecode(p).Statement : [for a in s.Action : !strcontains(a, "*")]]
    ]))
    error_message = "와일드카드 액션 금지"
  }
  assert {
    condition     = jsondecode(aws_iam_role.approval_executor[0].assume_role_policy).Statement[0].Principal == { Service = "lambda.amazonaws.com" }
    error_message = "L5 신뢰 주체는 Lambda 서비스뿐"
  }
  assert {
    condition     = coalesce(aws_lambda_function.approval_executor[0].reserved_concurrent_executions, -1) == -1
    error_message = "L5 는 예약 동시성을 설정하지 않는다(0 은 실행 차단, 양수는 현재 한도에서 거부)"
  }
  assert {
    condition     = aws_lambda_function_event_invoke_config.approval_executor[0].maximum_retry_attempts == 0
    error_message = "L5 비동기 재시도는 0"
  }
  assert {
    condition     = tolist(aws_lambda_function.approval_executor[0].vpc_config[0].subnet_ids) == tolist(["subnet-0aaaaaaaaaaaaaaa1", "subnet-0aaaaaaaaaaaaaaa2"]) || toset(aws_lambda_function.approval_executor[0].vpc_config[0].subnet_ids) == toset(["subnet-0aaaaaaaaaaaaaaa1", "subnet-0aaaaaaaaaaaaaaa2"])
    error_message = "L5 는 PG private_app 서브넷에 연결"
  }
  assert {
    condition     = aws_lambda_function.approval_executor[0].environment[0].variables["IO_EKS_ENDPOINT"] == "https://ABCDEF.gr7.ap-northeast-2.eks.amazonaws.com" && aws_lambda_function.approval_executor[0].environment[0].variables["IO_STALE_SECONDS"] == "300" && aws_lambda_function.approval_executor[0].timeout == 120
    error_message = "L5 환경변수·제한 시간"
  }
  assert {
    condition = alltrue([
      aws_vpc_security_group_ingress_rule.cluster_from_lambda[0].security_group_id == "sg-0cccccccccccccccc",
      aws_vpc_security_group_ingress_rule.cluster_from_lambda[0].referenced_security_group_id == "sg-0aaaaaaaaaaaaaaaa",
      aws_vpc_security_group_ingress_rule.cluster_from_lambda[0].from_port == 443,
      aws_vpc_security_group_ingress_rule.cluster_from_lambda[0].to_port == 443,
    ])
    error_message = "클러스터 SG 규칙은 Lambda SG -> 443 하나"
  }
  assert {
    condition     = aws_vpc_security_group_egress_rule.lambda_https[0].from_port == 443 && aws_vpc_security_group_egress_rule.lambda_https[0].ip_protocol == "tcp"
    error_message = "L5 SG 는 HTTPS 만 나간다"
  }
  # 환경변수에 비밀 이름만 있고 값처럼 보이는 것이 없다
  assert {
    condition = alltrue([
      for k, v in merge(aws_lambda_function.event_handler[0].environment[0].variables, aws_lambda_function.approval_executor[0].environment[0].variables) :
      !can(regex("(xox[abp]-|BEGIN [A-Z ]*PRIVATE KEY|hooks\\.slack\\.com)", v))
    ])
    error_message = "Lambda 환경변수에 비밀값 형태가 있다"
  }
}

# ------------------------------------------------------------------ 3b. Kiro 호스트만 켠 상태(B1): 보안 설정·최소 권한·SSM 문서
run "kiro_host_only" {
  command = apply

  variables {
    enable_collector         = false
    enable_event_handler     = false
    enable_approval_executor = false
    enable_kiro_host         = true
  }

  # 다른 구성 요소와 독립: Kiro 만 켜도 Collector·L4·L5 리소스는 없다. PG State 는 읽는다(VPC·클러스터 SG)
  assert {
    condition     = length(aws_iam_role.collector) + length(aws_lambda_function.event_handler) + length(aws_lambda_function.approval_executor) + length(aws_security_group.lambda_eks) + length(aws_iam_role.listener) == 0
    error_message = "Kiro 호스트만 켰는데 다른 구성 요소가 생겼다"
  }
  assert {
    condition     = length(data.terraform_remote_state.network) == 1 && length(data.terraform_remote_state.cluster) == 1
    error_message = "Kiro 호스트는 PG network·cluster State 를 읽어야 한다"
  }

  # --- EC2: 공인 IP·IMDS·키·user_data·서브넷
  assert {
    condition     = aws_instance.kiro[0].associate_public_ip_address == false && aws_instance.kiro[0].subnet_id == "subnet-0aaaaaaaaaaaaaaa1"
    error_message = "Kiro EC2 는 공인 IP 없이 private-app 서브넷에 있어야 한다"
  }
  assert {
    condition = (
      aws_instance.kiro[0].metadata_options[0].http_tokens == "required" &&
      aws_instance.kiro[0].metadata_options[0].http_put_response_hop_limit == 1 &&
      aws_instance.kiro[0].metadata_options[0].http_endpoint == "enabled" &&
      aws_instance.kiro[0].metadata_options[0].instance_metadata_tags == "disabled"
    )
    error_message = "IMDSv2 필수·hop 1·태그 노출 끔이어야 한다"
  }
  assert {
    condition     = try(length(aws_instance.kiro[0].key_name), 0) == 0 && try(length(aws_instance.kiro[0].user_data), 0) == 0 && try(length(aws_instance.kiro[0].user_data_base64), 0) == 0 # null·빈 값만 허용
    error_message = "키 페어·user_data 를 쓰지 않는다(접속은 SSM, 설치는 사람이)"
  }
  assert {
    condition     = aws_instance.kiro[0].vpc_security_group_ids == toset(["sg-0aaaaaaaaaaaaaaaa"]) && aws_instance.kiro[0].instance_type == "m7i-flex.large" && aws_instance.kiro[0].ami == "ami-0123456789abcdef0"
    error_message = "Kiro EC2 SG·타입·AMI 가 다르다"
  }
  # --- EBS
  assert {
    condition = (
      aws_instance.kiro[0].root_block_device[0].encrypted == true &&
      aws_instance.kiro[0].root_block_device[0].volume_type == "gp3" &&
      aws_instance.kiro[0].root_block_device[0].volume_size == 20 &&
      aws_instance.kiro[0].root_block_device[0].delete_on_termination == true &&
      length(aws_instance.kiro[0].ebs_block_device) == 0
    )
    error_message = "루트 EBS 는 gp3 20GiB 암호화, 추가 볼륨 없음"
  }
  # --- 네트워크: 나가는 443 하나, 클러스터 SG 로 들어가는 443 하나(Kiro SG 에서만)
  assert {
    condition = (
      aws_vpc_security_group_egress_rule.kiro_https[0].security_group_id == "sg-0aaaaaaaaaaaaaaaa" &&
      aws_vpc_security_group_egress_rule.kiro_https[0].ip_protocol == "tcp" &&
      aws_vpc_security_group_egress_rule.kiro_https[0].from_port == 443 && aws_vpc_security_group_egress_rule.kiro_https[0].to_port == 443
    )
    error_message = "Kiro SG 는 나가는 TCP 443 만"
  }
  assert {
    condition = (
      aws_vpc_security_group_ingress_rule.cluster_from_kiro[0].security_group_id == "sg-0cccccccccccccccc" &&
      aws_vpc_security_group_ingress_rule.cluster_from_kiro[0].referenced_security_group_id == "sg-0aaaaaaaaaaaaaaaa" &&
      aws_vpc_security_group_ingress_rule.cluster_from_kiro[0].cidr_ipv4 == null &&
      aws_vpc_security_group_ingress_rule.cluster_from_kiro[0].from_port == 443 && aws_vpc_security_group_ingress_rule.cluster_from_kiro[0].to_port == 443
    )
    error_message = "클러스터 SG 인바운드는 Kiro SG 에서 오는 443 하나"
  }
  assert {
    condition     = aws_security_group.kiro[0].vpc_id == "vpc-0bbbbbbbbbbbbbbbb"
    error_message = "Kiro SG 는 PG Dev VPC 에"
  }
  # --- IAM: 신뢰 주체 EC2 하나, 인라인 정책은 증거 읽기만, 관리형은 SSM Core 하나
  assert {
    condition = jsondecode(aws_iam_role.kiro[0].assume_role_policy).Statement == [{
      Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole"
    }]
    error_message = "Kiro 역할은 EC2 만 맡을 수 있어야 한다"
  }
  assert {
    condition     = toset(flatten([for s in jsondecode(aws_iam_role_policy.kiro[0].policy).Statement : s.Action])) == toset(["s3:GetObject", "s3:ListBucket", "secretsmanager:GetSecretValue"])
    error_message = "Kiro 인라인 정책 액션은 S3 GetObject·ListBucket, 비밀 읽기 셋뿐(L5 호출 금지)"
  }
  assert {
    condition     = flatten([for s in jsondecode(aws_iam_role_policy.kiro[0].policy).Statement : s.Resource if contains(flatten([s.Action]), "secretsmanager:GetSecretValue")]) == ["arn:aws:secretsmanager:ap-northeast-2:111122223333:secret:incidentops/dev/kiro-slack-??????"]
    error_message = "Kiro 비밀 읽기는 kiro-slack 하나(GitHub 비밀은 B7, 다른 비밀 금지)"
  }
  assert {
    condition     = length([for s in jsondecode(aws_iam_role_policy.kiro[0].policy).Statement : s if length(setintersection(toset(flatten([s.Action])), toset(["lambda:InvokeFunction", "secretsmanager:GetSecretValue"]))) > 0 && length(flatten([s.Action])) > 1]) == 0
    error_message = "Lambda·비밀 권한은 각각 단독 문장이어야 한다(다른 액션과 리소스를 섞지 않는다)"
  }
  # --- EKS access entry: view 정책을 parking-guardian 네임스페이스에만, 그룹 없음
  assert {
    condition = (
      aws_eks_access_entry.kiro[0].cluster_name == "pg-dev" && aws_eks_access_entry.kiro[0].type == "STANDARD" &&
      aws_eks_access_entry.kiro[0].principal_arn == aws_iam_role.kiro[0].arn &&
      try(length(aws_eks_access_entry.kiro[0].kubernetes_groups), 0) == 0
    )
    error_message = "Kiro access entry 는 pg-dev·STANDARD·Kiro 역할, Kubernetes 그룹 없음"
  }
  assert {
    condition = (
      aws_eks_access_policy_association.kiro_view[0].policy_arn == "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy" &&
      aws_eks_access_policy_association.kiro_view[0].access_scope[0].type == "namespace" &&
      toset(aws_eks_access_policy_association.kiro_view[0].access_scope[0].namespaces) == toset(["parking-guardian"])
    )
    error_message = "Kiro EKS 권한은 AmazonEKSViewPolicy 를 parking-guardian 네임스페이스에만"
  }
  assert {
    condition = toset(flatten([for s in jsondecode(aws_iam_role_policy.kiro[0].policy).Statement : s.Resource if contains(flatten([s.Action]), "s3:GetObject")])) == toset([
      "arn:aws:s3:::incidentops-evidence-yh/state/open/*", "arn:aws:s3:::incidentops-evidence-yh/incidents/*",
    ])
    error_message = "Kiro 읽기는 state/open/*·incidents/* 만"
  }
  assert {
    condition = alltrue([for s in jsondecode(aws_iam_role_policy.kiro[0].policy).Statement :
      (s.Resource == ["arn:aws:s3:::incidentops-evidence-yh"] && lookup(s, "Condition", null) == null) if contains(flatten([s.Action]), "s3:ListBucket")
    ])
    error_message = "Kiro ListBucket 은 증거 버킷 하나(없는 키 404)"
  }
  assert {
    condition     = alltrue([for s in jsondecode(aws_iam_role_policy.kiro[0].policy).Statement : s.Effect == "Allow" && !contains(flatten([s.Resource]), "*")])
    error_message = "Kiro 인라인 정책에 리소스 * 가 있으면 안 된다"
  }
  assert {
    condition     = aws_iam_role_policy_attachment.kiro_ssm_core[0].policy_arn == "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore" && data.aws_iam_policy.ssm_core[0].name == "AmazonSSMManagedInstanceCore"
    error_message = "관리형 정책은 AmazonSSMManagedInstanceCore 하나"
  }
  assert {
    condition     = aws_iam_instance_profile.kiro[0].role == "incidentops-dev-kiro"
    error_message = "Instance Profile 은 Kiro 역할 하나"
  }
  # --- SSM 문서: 저장소 원본과 같은 내용, 값은 환경변수로만, 형식 검사 5개
  assert {
    condition     = aws_ssm_document.kiro_run[0].name == "incidentops-dev-kiro-run" && aws_ssm_document.kiro_run[0].document_type == "Command" && aws_ssm_document.kiro_run[0].document_format == "JSON"
    error_message = "SSM 문서 이름·유형·형식"
  }
  assert {
    condition     = jsondecode(aws_ssm_document.kiro_run[0].content) == yamldecode(file("${path.module}/../../../kiro/ssm/document.yaml"))
    error_message = "SSM 문서 내용이 kiro/ssm/document.yaml 과 다르다"
  }
  assert {
    condition = alltrue([for n, p in jsondecode(aws_ssm_document.kiro_run[0].content).parameters :
      p.interpolationType == "ENV_VAR" && startswith(p.allowedPattern, "^") && endswith(p.allowedPattern, "$")
    ]) && length(jsondecode(aws_ssm_document.kiro_run[0].content).parameters) == 5
    error_message = "SSM 문서 매개변수 5개 모두 ENV_VAR 전달 + 앞뒤 고정 형식 검사"
  }
  assert {
    condition     = jsondecode(aws_ssm_document.kiro_run[0].content).mainSteps[0].inputs.runCommand == ["exec /opt/incidentops/bin/io-run"] && !strcontains(aws_ssm_document.kiro_run[0].content, "{{")
    error_message = "SSM 문서는 고정 실행 파일 하나만 부르고 값을 명령에 끼워 넣지 않는다"
  }
  assert {
    condition     = jsondecode(aws_ssm_document.kiro_run[0].content).parameters.IncidentId.allowedPattern == "^INC-[0-9]{3,12}$"
    error_message = "IncidentId 형식 검사가 원본과 다르다(JSON 변환 확인)"
  }
}

# Kiro AMI·타입·디스크 입력 검증
run "kiro_host_requires_ami" {
  command = plan
  variables {
    enable_kiro_host = true
    kiro_ami_id      = ""
  }
  expect_failures = [var.kiro_ami_id]
}

run "kiro_instance_type_limited" {
  command = plan
  variables {
    enable_kiro_host     = true
    kiro_instance_type   = "m7i.4xlarge"
    kiro_root_volume_gib = 5
  }
  expect_failures = [var.kiro_instance_type, var.kiro_root_volume_gib]
}

run "kiro_ami_must_be_x86" {
  command = plan
  variables {
    enable_kiro_host = true
  }
  override_data {
    target = data.aws_ami.kiro[0]
    values = { architecture = "arm64", name = "al2023-ami-2023.9.20261201.0-kernel-6.12-arm64" }
  }
  expect_failures = [aws_instance.kiro]
}

run "kiro_ami_must_not_be_minimal" {
  command = plan
  variables {
    enable_kiro_host = true
  }
  override_data {
    target = data.aws_ami.kiro[0]
    values = { architecture = "x86_64", name = "al2023-ami-minimal-2023.9.20261201.0-kernel-6.12-x86_64" }
  }
  expect_failures = [aws_instance.kiro]
}

run "kiro_ami_must_not_be_al2" {
  command = plan
  variables {
    enable_kiro_host = true
  }
  override_data {
    target = data.aws_ami.kiro[0]
    values = { architecture = "x86_64", name = "amzn2-ami-kernel-5.10-hvm-2.0.20261201.0-x86_64-gp2" }
  }
  expect_failures = [aws_instance.kiro]
}

run "kiro_ssm_document_default_must_be_latest" {
  command   = apply
  state_key = "ssm_default_version" # 앞 run 이 만든 문서가 State 에 있으면 override 가 적용되지 않는다(새로 만들 때만 적용)
  variables {
    enable_kiro_host = true
  }
  override_resource {
    target = aws_ssm_document.kiro_run[0]
    values = { default_version = "1", latest_version = "2" }
  }
  expect_failures = [aws_ssm_document.kiro_run]
}

# ------------------------------------------------------------------ 4. 수동 구성 전에는 켤 수 없다
run "event_handler_without_kiro_host" {
  command = plan
  variables {
    enable_event_handler = true
    enable_kiro_host     = false
  }
  assert {
    condition     = length(aws_lambda_function.event_handler) == 1 && length(aws_instance.kiro) == 0
    error_message = "L4 는 Kiro 없이 켤 수 있어야 한다"
  }
}

run "event_rule_can_be_enabled" {
  command = plan
  variables {
    enable_event_handler = true
    event_rule_enabled   = true
  }
  assert {
    condition     = aws_cloudwatch_event_rule.investigation[0].state == "ENABLED"
    error_message = "event_rule_enabled=true 면 활성"
  }
}

run "test_workloads_reach_both_lambdas" {
  command = plan
  variables {
    enable_event_handler     = true
    enable_approval_executor = true
    test_workloads           = ["web-cache"]
  }
  assert {
    condition = (
      aws_lambda_function.event_handler[0].environment[0].variables.IO_TEST_WORKLOADS == "web-cache" &&
      aws_lambda_function.approval_executor[0].environment[0].variables.IO_TEST_WORKLOADS == "web-cache"
    )
    error_message = "시험 workload 는 지정한 값이 L4·L5 에 같이 전달된다"
  }
}

# 기본값: 두 Lambda 모두 시험 workload 없음
run "test_workloads_default_empty" {
  command = plan
  variables {
    enable_event_handler     = true
    enable_approval_executor = true
  }
  assert {
    condition     = aws_lambda_function.approval_executor[0].environment[0].variables.IO_TEST_WORKLOADS == ""
    error_message = "L5 시험 workload 기본값은 빈 값"
  }
}

run "listener_requires_approval_executor" {
  command = plan
  variables {
    enable_listener          = true
    enable_approval_executor = false
  }
  expect_failures = [var.enable_listener]
}

run "test_workloads_reject_real_services" {
  command = plan
  variables {
    test_workloads = ["backend"]
  }
  expect_failures = [var.test_workloads]
}

run "event_handler_requires_agent_space" {
  command = plan
  variables {
    enable_event_handler = true
    enable_kiro_host     = true
    agent_space_id       = ""
  }
  expect_failures = [var.agent_space_id]
}

run "approval_executor_requires_ext_inputs" {
  command = plan
  variables {
    enable_approval_executor = true
    approver_slack_user_ids  = []
    approval_bot_id          = ""
  }
  expect_failures = [var.approver_slack_user_ids, var.approval_bot_id]
}

# ------------------------------------------------------------------ 5. 동시성·시간
run "timeout_must_be_half_of_stale" {
  command = plan
  variables {
    approval_executor_timeout_seconds = 200
    approval_executor_stale_seconds   = 300
  }
  expect_failures = [var.approval_executor_stale_seconds]
}

run "secret_names_must_follow_convention" {
  command = plan
  variables {
    secret_names = {
      collector_token   = "incidentops/dev/collector-token"
      ops_agent_webhook = "incidentops/dev/ops-agent-webhook"
      slack_bot         = "pg-dev/*"
      listener_slack    = "incidentops/dev/listener-slack"
      kiro_slack        = "incidentops/dev/kiro-slack"
    }
  }
  expect_failures = [var.secret_names]
}

# ------------------------------------------------------------------ 6. 배포 묶음이 없으면 막는다
run "missing_package_blocks" {
  command = plan
  variables {
    enable_approval_executor = true
    lambda_package_dir       = "tests/does-not-exist"
  }
  expect_failures = [aws_lambda_function.approval_executor]
}
