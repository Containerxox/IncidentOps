# 승인 실행 Lambda(L5, TF-IO). Kiro Crew 가 동기 호출한다(Kiro 역할의 lambda:InvokeFunction 은 CON).
# EKS 권한은 IAM 이 아니라 access entry(CON) + Kubernetes RBAC(GIT, k8s/rbac/approval-executor.yaml)로 준다.
# 코드는 STS GetCallerIdentity 서명 URL 로 토큰을 직접 만들고 Endpoint·CA 는 환경변수로 받으므로 eks:DescribeCluster 가 필요 없다.
#
# 권한(L5 코드의 실제 호출):
#   S3 Get/Put  actions/*, state/open/*     List  증거 버킷(조건 없음, 없는 키 404)
#   secretsmanager:GetSecretValue  Approver GitHub App 키, Slack 봇 토큰
#   logs   자기 로그 그룹(스트림 생성·쓰기)
#   ec2    VPC 연결용 ENI 관리(아래 VpcNetworkInterfaces 설명)
# 없는 것: state/counter.json·incidents/·unmatched/ 접근, sts:AssumeRole, eks:*, lambda:*

locals {
  approval_executor_zip = "${path.module}/${var.lambda_package_dir}/approval_executor.zip"

  approval_executor_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ActionsAndState"
        Effect = "Allow"
        Action = ["s3:GetObject", "s3:PutObject"]
        Resource = [
          "${aws_s3_bucket.evidence.arn}/actions/*",
          "${aws_s3_bucket.evidence.arn}/state/open/*",
        ]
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
        Sid      = "ReadOwnSecrets"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [local.secret_arn.approver_app, local.secret_arn.slack_bot]
      },
      {
        Sid      = "OwnLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = ["${aws_cloudwatch_log_group.approval_executor.arn}:*"]
      },
      {
        # Lambda 가 VPC 에 Hyperplane ENI 를 만들고 지우는 데 쓰는 권한(AWSLambdaVPCAccessExecutionRole 과 같은 6개).
        # Resource "*" 인 이유: 공식 문서가 "Resource": "*" 를 요구한다(Describe* 는 리소스 수준 제한을 지원하지 않고,
        # ENI ARN 은 만들기 전에 알 수 없다). 관리형 정책 대신 인라인으로 써서 AWS 가 관리형 정책에 액션을 추가해도 넓어지지 않게 한다.
        # 이 역할은 Lambda 서비스만 맡을 수 있으므로 다른 주체가 이 권한으로 ENI 를 만들 수 없다.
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

resource "aws_iam_role" "approval_executor" {
  count       = var.enable_approval_executor ? 1 : 0
  name        = local.approval_executor_name
  description = "Execution role for IncidentOps approval executor Lambda (L5). Trusted by Lambda service only"

  # 신뢰 주체는 Lambda 서비스뿐이다. Kiro 역할(CON)은 이 역할을 맡을 수 없다(권한 분리, 설계 §5-1)
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "approval_executor" {
  count  = var.enable_approval_executor ? 1 : 0
  name   = "approval-executor"
  role   = aws_iam_role.approval_executor[0].name
  policy = jsonencode(local.approval_executor_policy)
}

resource "aws_lambda_function" "approval_executor" {
  count         = var.enable_approval_executor ? 1 : 0
  function_name = local.approval_executor_name
  description   = "IncidentOps L5: Slack-approved one-time recovery (pod delete, PR merge)"
  role          = aws_iam_role.approval_executor[0].arn

  runtime       = "python3.14"
  architectures = ["x86_64"] # cryptography 51.0.1 abi3 manylinux_2_17_x86_64 wheel 과 맞춘다
  handler       = "handler.lambda_handler"
  memory_size   = 256 # [가정]

  # 실행 선점 만료(IO_STALE_SECONDS)의 절반 이하(변수 검증). 실행 중에 선점이 만료돼 다른 요청이 같은 조치를 시작하지 않게 한다
  timeout = var.approval_executor_timeout_seconds

  # 기본 1(설계). 동시 요청은 Lambda 가 스로틀(429)한다. Kiro 의 처리 방식은 실연동 검증 항목(V57)
  reserved_concurrent_executions = var.approval_executor_reserved_concurrency

  filename         = local.approval_executor_zip
  source_code_hash = filebase64sha256(local.approval_executor_zip)

  # PG Dev VPC 의 private_app 서브넷. EKS private endpoint 는 VPC 안, Slack·GitHub·STS·Secrets Manager 는 PG NAT, S3 는 Gateway Endpoint
  vpc_config {
    subnet_ids         = local.pg_private_subnet_ids
    security_group_ids = [aws_security_group.approval_executor[0].id]
  }

  # 비밀값이 아니라 이름·ID 만 넣는다. CA 데이터는 공개 인증서다
  environment {
    variables = {
      IO_BUCKET             = aws_s3_bucket.evidence.bucket
      IO_SLACK_CHANNEL      = var.slack_channel_id
      IO_SLACK_TOKEN_SECRET = var.secret_names.slack_bot
      IO_APPROVERS          = join(",", var.approver_slack_user_ids)
      IO_KIRO_BOT_ID        = var.kiro_slack_bot_id
      IO_GITHUB_APP_SECRET  = var.secret_names.approver_app
      IO_GITHUB_REPO        = var.config_repo
      IO_KIRO_GITHUB_LOGIN  = var.kiro_github_login
      IO_EKS_CLUSTER        = local.pg_cluster_name
      IO_EKS_ENDPOINT       = local.pg_cluster_endpoint
      IO_EKS_CA_DATA        = local.pg_cluster_ca_data
      IO_STALE_SECONDS      = tostring(var.approval_executor_stale_seconds)
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.approval_executor.name
  }

  lifecycle {
    precondition {
      condition     = fileexists(local.approval_executor_zip)
      error_message = "approval_executor.zip 이 없다. lambdas/build.sh 를 먼저 실행한다."
    }
    precondition {
      condition     = length(local.pg_private_subnet_ids) > 0
      error_message = "PG Dev network State 에 private_app_subnet_ids 가 없다(PG Dev 가 먼저 있어야 한다)."
    }
  }

  depends_on = [aws_iam_role_policy.approval_executor]
}

# Kiro 는 동기 호출한다. 혹시 비동기로 호출돼도 Lambda 가 자동 재시도하지 않게 한다(실행은 승인 1회에 1번)
resource "aws_lambda_function_event_invoke_config" "approval_executor" {
  count                        = var.enable_approval_executor ? 1 : 0
  function_name                = aws_lambda_function.approval_executor[0].function_name
  maximum_retry_attempts       = 0
  maximum_event_age_in_seconds = 60
}
