# L4·L5 Lambda 네트워크(TF-IO). 둘 다 "PG Dev VPC 안에서 HTTPS 만 나간다"로 규칙이 같아 SG 하나를 같이 쓴다(권한 분리는 IAM·RBAC 가 한다).
# 새로 만드는 네트워크 리소스는 SG 와 규칙뿐이다. VPC·private-app 서브넷·NAT·S3 Gateway Endpoint 는 PG 의 것을 그대로 쓴다. 기존 PG SG·규칙은 바꾸지 않는다.
# 규칙은 aws_security_group 의 inline 블록이 아니라 별도 리소스로 쓴다(Infra 와 같은 방식):
# 다른 State 에서 규칙을 추가해도 TF-PG plan 이 "모르는 규칙" 으로 지우지 않는다.
#
# 경로: EKS API(private endpoint, VPC 안. Alertmanager 는 EKS API 의 service proxy 로 조회), S3(Gateway Endpoint),
#       Slack·Secrets Manager·DevOps Agent API(PG NAT 경유). STS 토큰은 서명 URL 을 만들 뿐이라 Lambda 가 STS 를 호출하지 않는다.
# 삭제 순서: PG network·cluster 보다 먼저 L4·L5 를 끈다. VPC Lambda 의 ENI 정리에 시간이 걸려 SG 삭제가 늦어질 수 있다.

resource "aws_security_group" "lambda_eks" {
  count       = local.need_lambda_sg ? 1 : 0
  name        = "${var.name_prefix}-lambda-eks"
  description = "IncidentOps L4 and L5 Lambda: HTTPS out only"
  vpc_id      = local.pg_vpc_id

  tags = {
    Name = "${var.name_prefix}-lambda-eks"
  }
}

# 대상이 여러 공개 서비스라 IP 로 좁힐 수 없다. 들어오는 규칙은 없다. DNS(VPC Resolver)는 SG 규칙과 무관하다.
resource "aws_vpc_security_group_egress_rule" "lambda_https" {
  count             = local.need_lambda_sg ? 1 : 0
  security_group_id = aws_security_group.lambda_eks[0].id
  description       = "HTTPS out (EKS API, Slack, AWS APIs)"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# 교차 소유: 규칙은 TF-IO, 대상 SG(EKS 클러스터 SG)는 EKS 가 만들고 TF-PG 가 출력한다.
resource "aws_vpc_security_group_ingress_rule" "cluster_from_lambda" {
  count                        = local.need_lambda_sg ? 1 : 0
  security_group_id            = local.pg_cluster_sg_id
  description                  = "EKS API from IncidentOps L4 and L5 Lambda"
  referenced_security_group_id = aws_security_group.lambda_eks[0].id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}
