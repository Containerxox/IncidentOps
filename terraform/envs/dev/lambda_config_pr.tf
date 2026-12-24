# 설정 복원 Draft PR Lambda(L6, TF-IO). 기본값은 꺼짐(enable_config_pr = false): 이때 아래 리소스는 하나도 만들지 않는다.
# L4 가 비동기로 부르고(PR 생성), 1분 일정 규칙이 열린 PR 을 추적한다. VPC 에 넣지 않는다(EKS 를 읽지 않고 GitHub 만 부른다).
#
# 권한(L6 코드의 실제 호출):
#   S3 Get      incidents/*(증거·복구 기록)       Get/Put  state/open/*, actions/pr/*     List  증거 버킷(조건 없음, 없는 키 404)
#   secretsmanager:GetSecretValue  GitHub App 비밀 하나 {app_id|client_id, installation_id, private_key}. 값은 사용자가 콘솔에서 만든다
#   logs        자기 로그 그룹
# 없는 것: eks:*, ec2:*, lambda:*, sts:AssumeRole, Slack 비밀, actions/ 의 승인·실행 기록, state/counter.json
# GitHub 권한(App 설치 설정, IAM 아님): Contents RW, Pull requests RW, Checks Read. main 변경·병합은 Ruleset(A′)이 막는다

variable "enable_config_pr" {
  description = "설정 복원 Draft PR Lambda(L6). Config Ruleset 과 보강 시험(B1~B6)을 마치기 전에는 켜지 않는다."
  type        = bool
  default     = false

  validation {
    condition     = !var.enable_config_pr || (var.enable_event_handler && length(var.config_pr_targets) > 0)
    error_message = "L6 를 켜려면 enable_event_handler = true 이고 config_pr_targets 가 있어야 한다."
  }
}

variable "config_pr_repo" {
  description = "PR 을 만들 Config 저장소(owner/name)."
  type        = string
  default     = "Containerxox/Parking-guardian-config"
}

variable "config_pr_targets" {
  description = "복원 PR 을 허용하는 workload(키)와 파일·Deployment·컨테이너·Argo 앱·limit 상한. 여기 없는 것은 바꾸지 않는다."
  type = map(object({
    path       = string
    deployment = string
    container  = string
    argo_app   = string
    max        = string
  }))
  default = {}

  validation {
    condition = alltrue([for k, t in var.config_pr_targets :
    k == t.deployment && can(regex("^[A-Za-z0-9._/-]+\\.ya?ml$", t.path)) && !strcontains(t.path, "..") && can(regex("^[0-9]+(Mi|Gi)$", t.max))])
    error_message = "키는 deployment 이름과 같고, path 는 저장소 안 YAML, max 는 Mi·Gi 값이어야 한다."
  }
}

variable "config_pr_secret_name" {
  description = "GitHub App 비밀의 Secrets Manager 이름(값이 아니다)."
  type        = string
  default     = "incidentops/dev/github-app"

  validation {
    condition     = can(regex("^incidentops/dev/[a-z0-9-]{1,64}$", var.config_pr_secret_name))
    error_message = "비밀 이름은 incidentops/dev/<소문자·숫자·하이픈> 규칙을 따라야 한다."
  }
}

locals {
  config_pr_name = "${var.name_prefix}-config-pr"
  config_pr_zip  = "${path.module}/${var.lambda_package_dir}/config_pr.zip"

  # L4 에 더하는 환경 변수. 꺼져 있으면 아무것도 더하지 않는다
  config_pr_event_handler_env = var.enable_config_pr ? {
    IO_CONFIG_PR_FUNCTION = local.config_pr_name
    IO_PR_WORKLOADS       = join(",", keys(var.config_pr_targets))
  } : {}
}

resource "aws_cloudwatch_log_group" "config_pr" {
  count             = var.enable_config_pr ? 1 : 0
  name              = "/aws/lambda/${local.config_pr_name}"
  retention_in_days = var.log_retention_days.lambda
}

resource "aws_iam_role" "config_pr" {
  count       = var.enable_config_pr ? 1 : 0
  name        = local.config_pr_name
  description = "Execution role for IncidentOps config restore PR Lambda (L6). No EKS, no Slack"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "config_pr" {
  count = var.enable_config_pr ? 1 : 0
  name  = "config-pr"
  role  = aws_iam_role.config_pr[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadIncidentEvidence"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["${aws_s3_bucket.evidence.arn}/incidents/*"]
      },
      {
        Sid    = "StateAndPrAudit"
        Effect = "Allow"
        Action = ["s3:GetObject", "s3:PutObject"]
        Resource = [
          "${aws_s3_bucket.evidence.arn}/state/open/*",
          "${aws_s3_bucket.evidence.arn}/actions/pr/*",
        ]
      },
      {
        # 없는 키가 404 가 되려면 조건 없는 ListBucket 이 필요하다(L5 와 같은 이유)
        Sid      = "ListEvidenceBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = [aws_s3_bucket.evidence.arn]
      },
      {
        Sid      = "ReadGitHubAppSecretOnly"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = ["arn:${local.partition}:secretsmanager:${local.region}:${local.account_id}:secret:${var.config_pr_secret_name}-??????"]
      },
      {
        Sid      = "OwnLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = ["${aws_cloudwatch_log_group.config_pr[0].arn}:*"]
      },
    ]
  })
}

# L4 는 L6 를 호출만 한다
resource "aws_iam_role_policy" "event_handler_invoke_config_pr" {
  count = var.enable_config_pr ? 1 : 0
  name  = "invoke-config-pr"
  role  = aws_iam_role.event_handler[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "InvokeConfigPrOnly"
      Effect   = "Allow"
      Action   = ["lambda:InvokeFunction"]
      Resource = [aws_lambda_function.config_pr[0].arn]
    }]
  })
}

resource "aws_lambda_function" "config_pr" {
  count         = var.enable_config_pr ? 1 : 0
  function_name = local.config_pr_name
  description   = "IncidentOps L6: verify and open a draft PR restoring a memory limit (never merges)"
  role          = aws_iam_role.config_pr[0].arn

  runtime       = "python3.14"
  architectures = ["x86_64"]
  handler       = "handler.lambda_handler"
  timeout       = 120 # [가정] GitHub 읽기·쓰기 여러 번
  memory_size   = 256 # [가정]

  filename         = local.config_pr_zip
  source_code_hash = filebase64sha256(local.config_pr_zip)

  environment {
    variables = {
      IO_BUCKET        = aws_s3_bucket.evidence.bucket
      IO_PR_REPO       = var.config_pr_repo
      IO_PR_TARGETS    = jsonencode(var.config_pr_targets)
      IO_GITHUB_SECRET = var.config_pr_secret_name
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.config_pr[0].name
  }

  lifecycle {
    precondition {
      condition     = fileexists(local.config_pr_zip)
      error_message = "config_pr.zip 이 없다. bash lambdas/build.sh config_pr 를 먼저 실행한다."
    }
  }

  depends_on = [aws_iam_role_policy.config_pr]
}

# 비동기 호출의 자동 재시도는 끈다. 중단된 생성은 감시 호출이 GitHub 를 조회해 정리한다(다시 만들지 않는다)
resource "aws_lambda_function_event_invoke_config" "config_pr" {
  count                        = var.enable_config_pr ? 1 : 0
  function_name                = aws_lambda_function.config_pr[0].function_name
  maximum_retry_attempts       = 0
  maximum_event_age_in_seconds = 3600
}

resource "aws_cloudwatch_event_rule" "config_pr_watch" {
  count               = var.enable_config_pr ? 1 : 0
  name                = "${local.config_pr_name}-watch"
  description         = "IncidentOps L6: watch open config restore PRs"
  schedule_expression = "rate(1 minute)"
}

resource "aws_cloudwatch_event_target" "config_pr_watch" {
  count = var.enable_config_pr ? 1 : 0
  rule  = aws_cloudwatch_event_rule.config_pr_watch[0].name
  arn   = aws_lambda_function.config_pr[0].arn
  input = jsonencode({ action = "watch" })
}

resource "aws_lambda_permission" "config_pr_watch" {
  count         = var.enable_config_pr ? 1 : 0
  statement_id  = "AllowScheduleRule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.config_pr[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.config_pr_watch[0].arn
}
