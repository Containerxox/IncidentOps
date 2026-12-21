# 교차 관리(I11): TF-PG 소유 ESO 역할 pg-dev-eso 에 TF-IO 가 인라인 정책 하나만 붙인다.
# - 역할, 기존 정책 secrets-read, ESO Pod Identity 연결은 만들거나 바꾸거나 지우지 않는다.
# - aws_iam_role_policy 는 자기 이름의 정책만 관리하므로 TF-PG plan 에 drift 로 나타나지 않는다.
# - 삭제는 TF-IO 가 먼저다(enable_collector=false 로 이 정책만 지운다). 그 뒤 list-role-policies 결과가 secrets-read 하나인지 확인한다.
# 범위: collector-token 하나(Alertmanager 가 Collector 에 보내는 Bearer). 다른 IncidentOps 비밀은 ESO 에 주지 않는다(2026-12-20 결정).
locals {
  eso_policy = {
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ReadCollectorToken"
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
      Resource = [local.secret_arn.collector_token]
    }]
  }
}

resource "aws_iam_role_policy" "eso_collector_token" {
  count  = var.enable_collector ? 1 : 0
  name   = "incidentops-collector-token-read"
  role   = data.aws_iam_role.eso[0].name
  policy = jsonencode(local.eso_policy)
}
