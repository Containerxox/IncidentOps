# 이벤트 처리 Lambda(L4, TF-IO). EventBridge 가 비동기로 호출한다(규칙은 eventbridge.tf, 기본 비활성).
# 사건·조사 검증, 복구 대상 선정, 조건 확인, Slack 승인 요청까지 한다. 복구(삭제)와 L5 호출은 하지 않는다.
# 대상 확인에 EKS API(private endpoint)가 필요해 PG Dev VPC 에 연결한다(network.tf).
#
# 권한(L4 코드의 실제 호출):
#   aidevops:ListJournalRecords, GetBacklogTask   지정 Agent Space 하나
#   S3 Get/Put  state/open/*, unmatched/*    Get incidents/*(지시문 검사)    Put incidents/*/agent/*, actions/threads/*(스레드 색인)
#      List  증거 버킷(조건 없음, 없는 키 404)
#   secretsmanager:GetSecretValue Slack 봇 토큰
#   logs, ec2(VPC ENI)
# 없는 것: lambda:*, ssm:*, eks:*(IAM), sts:AssumeRole, state/counter.json, actions/ 의 실행·승인 기록
# Kubernetes 권한은 access entry 그룹(eks_access.tf) + k8s/recovery/rbac-event-handler.yaml(get·list 만)

locals {
  event_handler_zip = "${path.module}/${var.lambda_package_dir}/event_handler.zip"

  event_handler_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        # 리소스 형식: arn:aws:aidevops:<region>:<account>:agentspace/<id> (Service Authorization Reference, 원문 재확인 V56)
        Sid      = "ReadInvestigationSummary"
        Effect   = "Allow"
        Action   = ["aidevops:ListJournalRecords", "aidevops:GetBacklogTask"] # GetBacklogTask: Read, 리소스 agentspace 필수(작업 단위 리소스 없음)
        Resource = ["arn:${local.partition}:aidevops:${local.region}:${local.account_id}:agentspace/${var.agent_space_id}"]
      },
      {
        Sid    = "StateAndUnmatched"
        Effect = "Allow"
        Action = ["s3:GetObject", "s3:PutObject"]
        Resource = [
          "${aws_s3_bucket.evidence.arn}/state/open/*",
          "${aws_s3_bucket.evidence.arn}/unmatched/*",
        ]
      },
      {
        Sid      = "WriteAgentSummary"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = ["${aws_s3_bucket.evidence.arn}/incidents/*/agent/*"]
      },
      {
        Sid      = "ReadEvidence"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["${aws_s3_bucket.evidence.arn}/incidents/*"]
      },
      {
        Sid      = "WriteThreadIndex"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = ["${aws_s3_bucket.evidence.arn}/actions/threads/*"]
      },
      {
        # 없는 키 GetObject 가 403 이 아니라 404 가 되려면 조건 없는 ListBucket 이 필요하다(GetObject 에는 s3:prefix 가 없다).
        # Collector 와 같은 문제·같은 해결(2026-12-23 3-7 E5, V55 실측). 늘어나는 범위는 이 버킷의 키 이름 목록뿐이다.
        Sid      = "ListEvidenceBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = [aws_s3_bucket.evidence.arn]
      },
      {
        Sid      = "ReadSlackToken"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [local.secret_arn.slack_bot]
      },
      {
        Sid      = "OwnLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = ["${aws_cloudwatch_log_group.event_handler.arn}:*"]
      },
      {
        # Lambda VPC ENI 관리(L5 와 같은 6개, 이유는 lambda_approval_executor.tf)
        Sid    = "VpcNetworkInterfaces"
        Effect = "Allow"
        Action = [
          "ec2:CreateNetworkInterface",
          "ec2:DescribeNetworkInterfaces",
          "ec2:DescribeSubnets",
          "ec2:DeleteNetworkInterface",
          "ec2:AssignPrivateIpAddresses",
          "ec2:UnassignPrivateIpAddresses",
        ]
        Resource = ["*"]
      },
    ]
  }
}

resource "aws_iam_role" "event_handler" {
  count       = var.enable_event_handler ? 1 : 0
  name        = local.event_handler_name
  description = "Execution role for IncidentOps event handler Lambda (L4)"

  # 신뢰 주체는 Lambda 서비스뿐이다(사람·Kiro 는 이 역할을 맡을 수 없다)
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "event_handler" {
  count  = var.enable_event_handler ? 1 : 0
  name   = "event-handler"
  role   = aws_iam_role.event_handler[0].name
  policy = jsonencode(local.event_handler_policy)
}

resource "aws_lambda_function" "event_handler" {
  count         = var.enable_event_handler ? 1 : 0
  function_name = local.event_handler_name
  description   = "IncidentOps L4: Ops Agent investigation events -> incident state, Slack approval request (EKS read only)"
  role          = aws_iam_role.event_handler[0].arn

  runtime       = "python3.14"
  architectures = ["x86_64"]
  handler       = "handler.lambda_handler"
  timeout       = 120 # [가정] Journal 조회 + 증거 검사(S3 최대 40개) + EKS 읽기 + Slack 게시
  memory_size   = 256 # [가정]

  # ZIP 직접 업로드(50 MB 이하). lambdas/build.sh 가 만든다
  filename         = local.event_handler_zip
  source_code_hash = filebase64sha256(local.event_handler_zip)

  vpc_config {
    subnet_ids         = local.pg_private_subnet_ids
    security_group_ids = [aws_security_group.lambda_eks[0].id]
  }

  # 비밀값이 아니라 이름·ID 만 넣는다(State 와 콘솔에 보인다). CA 데이터는 공개 인증서다
  environment {
    variables = merge({
      IO_BUCKET             = aws_s3_bucket.evidence.bucket
      IO_AGENT_SPACE_ID     = var.agent_space_id
      IO_SLACK_CHANNEL      = var.slack_channel_id
      IO_SLACK_TOKEN_SECRET = var.secret_names.slack_bot
      IO_APPROVAL_BOT_ID    = var.approval_bot_id
      IO_TEST_WORKLOADS     = join(",", var.test_workloads)
      IO_EKS_CLUSTER        = local.pg_cluster_name
      IO_EKS_ENDPOINT       = local.pg_cluster_endpoint
      IO_EKS_CA_DATA        = local.pg_cluster_ca_data
    }, local.config_pr_event_handler_env)
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.event_handler.name
  }

  lifecycle {
    precondition {
      condition     = fileexists(local.event_handler_zip)
      error_message = "event_handler.zip 이 없다. lambdas/build.sh 를 먼저 실행한다."
    }
    precondition {
      condition     = length(local.pg_private_subnet_ids) > 0
      error_message = "PG Dev network State 에 private_app_subnet_ids 가 없다(PG Dev 가 먼저 있어야 한다)."
    }
  }

  depends_on = [aws_iam_role_policy.event_handler]
}

# EventBridge 는 비동기로 호출한다. L4 는 조건부 쓰기와 사건당 1회 표지로 재처리에 안전하므로 기본 재시도(2회)를 명시한다
resource "aws_lambda_function_event_invoke_config" "event_handler" {
  count                        = var.enable_event_handler ? 1 : 0
  function_name                = aws_lambda_function.event_handler[0].function_name
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 3600
}
