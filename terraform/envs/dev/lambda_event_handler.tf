# 이벤트 처리 Lambda(L4, TF-IO). Kiro 인스턴스·SSM 문서는 kiro_host.tf 를 직접 참조한다(enable_kiro_host 필요). EventBridge 규칙과 호출 권한(리소스 정책)은 사용자가 콘솔에서 만든다(CON).
# 그래서 여기서는 aws_lambda_permission 을 만들지 않는다(콘솔이 추가한 권한이 drift 로 지워지지 않는다).
# VPC 에 연결하지 않는다: 호출 대상(S3, DevOps Agent, SSM, Secrets Manager, Slack)이 모두 공개 엔드포인트다.
#
# 권한(L4 코드의 실제 호출):
#   aidevops:ListJournalRecords, GetBacklogTask   지정 Agent Space 하나(GetBacklogTask: reference 매칭, 2026-12-23 R1)
#   S3 Get/Put  state/open/*, unmatched/*     Put  incidents/*/agent/*     List  증거 버킷(조건 없음, 없는 키 404)
#   ssm:SendCommand               이 스택의 SSM 문서 + 이 스택의 Kiro 인스턴스 하나
#   secretsmanager:GetSecretValue Slack 봇 토큰
#   logs                          자기 로그 그룹(스트림 생성·쓰기)
# 없는 것: state/counter.json 쓰기, actions/ 접근, ListBacklogTasks·UpdateBacklogTask, ssm:GetCommandInvocation(코드가 호출하지 않는다)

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
        # 없는 키 GetObject 가 403 이 아니라 404 가 되려면 조건 없는 ListBucket 이 필요하다(GetObject 에는 s3:prefix 가 없다).
        # Collector 와 같은 문제·같은 해결(2026-12-23 3-7 E5, V55 실측). 늘어나는 범위는 이 버킷의 키 이름 목록뿐이다.
        Sid      = "ListEvidenceBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = [aws_s3_bucket.evidence.arn]
      },
      {
        # SendCommand 는 문서와 대상 인스턴스 둘 다 리소스로 평가된다. 둘 다 하나로 고정한다
        Sid    = "InvokeKiro"
        Effect = "Allow"
        Action = ["ssm:SendCommand"]
        Resource = [
          "arn:${local.partition}:ssm:${local.region}:${local.account_id}:document/${local.kiro_ssm_document_name}",
          "arn:${local.partition}:ec2:${local.region}:${local.account_id}:instance/${local.kiro_instance_id}",
        ]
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
  description   = "IncidentOps L4: Ops Agent investigation events -> incident state, Kiro request"
  role          = aws_iam_role.event_handler[0].arn

  runtime       = "python3.14"
  architectures = ["x86_64"]
  handler       = "handler.lambda_handler"
  timeout       = 60  # [가정] S3·Journal·SSM 호출 몇 번. SSM 명령 자체는 Kiro 에서 비동기로 돈다
  memory_size   = 256 # [가정]

  # ZIP 직접 업로드(50 MB 이하). lambdas/build.sh 가 만든다
  filename         = local.event_handler_zip
  source_code_hash = filebase64sha256(local.event_handler_zip)

  # 비밀값이 아니라 이름·ID 만 넣는다(State 와 콘솔에 보인다)
  environment {
    variables = {
      IO_BUCKET           = aws_s3_bucket.evidence.bucket
      IO_AGENT_SPACE_ID   = var.agent_space_id
      IO_KIRO_INSTANCE_ID = aws_instance.kiro[0].id           # kiro_host.tf 가 만든 인스턴스(수동 입력 없음)
      IO_SSM_DOCUMENT     = aws_ssm_document.kiro_run[0].name # 같은 스택이 올린 검증된 문서(kiro/ssm/document.yaml)
      # 안 B(2026-12-23): 이 apply 가 올린 버전 번호를 고정해 보낸다. 콘솔에서 기본 버전을 바꾸거나 새 버전을 만들어도 L4 는 이 번호만 실행한다.
      # 문서를 고치면 latest_version 이 바뀌어 같은 apply 에서 L4 설정도 갱신된다(postcondition 은 기본 == 최신을 함께 확인)
      IO_SSM_DOCUMENT_VERSION = aws_ssm_document.kiro_run[0].latest_version
      IO_SLACK_CHANNEL        = var.slack_channel_id
      IO_SLACK_TOKEN_SECRET   = var.secret_names.slack_bot
    }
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
