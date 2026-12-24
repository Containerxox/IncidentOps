# 승인 수신기(listener/, EKS Pod, Slack Socket Mode). 승인 답글을 기록하고 L5 를 한 번 부른다. Kubernetes 권한은 없다.
# Deployment 는 k8s/recovery/listener.yaml. Slack 비밀의 값과 비밀 자체는 다른 비밀처럼 사용자가 콘솔에서 만든다.
#
# 권한(수신기 코드의 실제 호출):
#   S3 Get  state/open/*, actions/listener/*     Put  actions/listener/*     List  증거 버킷(조건 없음, 없는 키 404)
#   secretsmanager:GetSecretValue  수신기용 Slack 비밀 {"token","app_token"} 하나
#   lambda:InvokeFunction          L5 함수 하나(한정자 없는 ARN)

locals {
  listener_role_name = "${var.name_prefix}-listener"

  listener_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadStateAndRecords"
        Effect = "Allow"
        Action = ["s3:GetObject"]
        Resource = [
          "${aws_s3_bucket.evidence.arn}/state/open/*",
          "${aws_s3_bucket.evidence.arn}/actions/listener/*",
        ]
      },
      {
        Sid      = "WriteRecords"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = ["${aws_s3_bucket.evidence.arn}/actions/listener/*"]
      },
      {
        Sid      = "ListEvidenceBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = [aws_s3_bucket.evidence.arn]
      },
      {
        Sid      = "ReadOwnSecrets"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [local.secret_arn.listener_slack]
      },
      {
        Sid      = "CallApprovalExecutorOnly"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = ["arn:${local.partition}:lambda:${local.region}:${local.account_id}:function:${local.approval_executor_name}"]
      },
    ]
  }
}

# 이미지 저장소는 Collector 와 같은 이유로 상시 보존한다(ecr.tf)
resource "aws_ecr_repository" "listener" {
  name                 = "incidentops/listener"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "AES256"
  }

  force_delete = false

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_ecr_lifecycle_policy" "listener" {
  repository = aws_ecr_repository.listener.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "keep last 5 images"
      selection = {
        tagStatus   = "any"
        countType   = "imageCountMoreThan"
        countNumber = 5
      }
      action = { type = "expire" }
    }]
  })
}

resource "aws_iam_role" "listener" {
  count       = var.enable_listener ? 1 : 0
  name        = local.listener_role_name
  description = "Pod Identity role for IncidentOps approval listener (monitoring/incidentops-listener)"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "pods.eks.amazonaws.com" }
      Action    = ["sts:AssumeRole", "sts:TagSession"]
    }]
  })
}

resource "aws_iam_role_policy" "listener" {
  count  = var.enable_listener ? 1 : 0
  name   = "listener"
  role   = aws_iam_role.listener[0].name
  policy = jsonencode(local.listener_policy)
}

resource "aws_eks_pod_identity_association" "listener" {
  count           = var.enable_listener ? 1 : 0
  cluster_name    = local.pg_cluster_name
  namespace       = "monitoring"
  service_account = "incidentops-listener"
  role_arn        = aws_iam_role.listener[0].arn
}
