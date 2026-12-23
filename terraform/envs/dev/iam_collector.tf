# Evidence Collector 의 Pod Identity 역할(TF-IO). 권한은 L3 코드의 실제 호출에서 뽑았다(L6 문서 §권한 대조).
#   S3        Get/Put: state/counter.json, state/open/*, incidents/*   List: 증거 버킷(조건 없음, 2026-12-23 E5 실패 대응)
#   Logs      PutLogEvents: 증거 요약 그룹의 collector 스트림 하나
#   Secrets   GetSecretValue: Ops Agent 웹훅, Slack 봇 토큰(Collector 가 직접 조회. collector-token 은 ESO 경유라 여기 없다)
# 없는 것: s3:DeleteObject(사건은 status=closed 로 닫는다), actions/·unmatched/ 접근, CloudWatch 메트릭 읽기(D29), ECR, EKS API 권한

locals {
  collector_role_name = "${var.name_prefix}-collector"

  collector_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EvidenceObjects"
        Effect = "Allow"
        Action = ["s3:GetObject", "s3:PutObject"]
        Resource = [
          "${aws_s3_bucket.evidence.arn}/state/counter.json",
          "${aws_s3_bucket.evidence.arn}/state/open/*",
          "${aws_s3_bucket.evidence.arn}/incidents/*",
        ]
      },
      {
        # 목록 조회 권한은 두 가지에 쓴다: (1) 감시 루프의 state/open/ 목록 (2) 없는 키를 읽을 때 403 이 아니라 404 를 받기.
        # S3 는 없는 객체 GetObject 에 대해 호출자에게 그 버킷 s3:ListBucket 이 있을 때만 404(NoSuchKey)를 준다.
        # 예전에는 s3:prefix 조건(state/open/)을 달았는데, GetObject 요청에는 s3:prefix 값이 없어 조건부 허용이 적용되지 않았다
        # → 첫 사건의 state/counter.json 읽기가 403 → Collector 503(2026-12-23 3-7 E5, V55 실측). 그래서 조건을 없앴다.
        # 늘어난 범위: 이 버킷의 키 이름 목록 조회뿐. actions/·unmatched/ 객체 내용은 위 EvidenceObjects 범위 밖이라 여전히 못 읽는다.
        Sid      = "ListEvidenceBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = [aws_s3_bucket.evidence.arn]
      },
      {
        Sid      = "EvidenceSummaryLog"
        Effect   = "Allow"
        Action   = ["logs:PutLogEvents"]
        Resource = ["${aws_cloudwatch_log_group.evidence_summary.arn}:log-stream:collector"]
      },
      {
        Sid      = "ReadOwnSecrets"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [local.secret_arn.ops_agent_webhook, local.secret_arn.slack_bot]
      },
    ]
  }
}

resource "aws_iam_role" "collector" {
  count       = var.enable_collector ? 1 : 0
  name        = local.collector_role_name
  description = "Pod Identity role for IncidentOps Evidence Collector (${var.collector_namespace}/${var.collector_service_account})"

  # Pod Identity 신뢰 정책(Infra 의 Pod Identity 역할과 같은 형식). 실제 Pod 연결은 아래 association 이 정한다
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "pods.eks.amazonaws.com" }
      Action    = ["sts:AssumeRole", "sts:TagSession"]
    }]
  })
}

resource "aws_iam_role_policy" "collector" {
  count  = var.enable_collector ? 1 : 0
  name   = "collector"
  role   = aws_iam_role.collector[0].name
  policy = jsonencode(local.collector_policy)
}

# PG Dev 클러스터의 ServiceAccount 와 역할을 잇는다. 연결 객체는 TF-IO 소유(OWNERSHIP: Dev 삭제 시 연결만 삭제)
resource "aws_eks_pod_identity_association" "collector" {
  count           = var.enable_collector ? 1 : 0
  cluster_name    = local.pg_cluster_name
  namespace       = var.collector_namespace
  service_account = var.collector_service_account
  role_arn        = aws_iam_role.collector[0].arn
}
