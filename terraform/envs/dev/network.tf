# L5 Lambda 네트워크(TF-IO). PG Dev VPC 에 SG 하나와 규칙을 더한다. 기존 PG SG·규칙은 바꾸지 않는다.
# 규칙은 aws_security_group 의 inline 블록이 아니라 별도 리소스로 쓴다(Infra 와 같은 방식):
# 다른 State 에서 규칙을 추가해도 TF-PG plan 이 "모르는 규칙" 으로 지우지 않는다.

resource "aws_security_group" "approval_executor" {
  count       = var.enable_approval_executor ? 1 : 0
  name        = local.approval_executor_name
  description = "IncidentOps approval executor Lambda: HTTPS out only"
  vpc_id      = local.pg_vpc_id

  tags = {
    Name = local.approval_executor_name
  }
}

# 나가는 HTTPS 만 연다: EKS API(VPC 안), Slack·GitHub·STS·Secrets Manager(NAT 경유), S3(Gateway Endpoint).
# 대상이 여러 공개 서비스라 IP 로 좁힐 수 없다. 들어오는 규칙은 없다(Lambda ENI 로 들어오는 연결이 없다).
# DNS(VPC Resolver)는 SG 규칙과 무관하다.
resource "aws_vpc_security_group_egress_rule" "approval_executor_https" {
  count             = var.enable_approval_executor ? 1 : 0
  security_group_id = aws_security_group.approval_executor[0].id
  description       = "HTTPS out (EKS API, Slack, GitHub, AWS APIs)"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# 교차 소유: 규칙은 TF-IO, 대상 SG(EKS 클러스터 SG)는 EKS 가 만들고 TF-PG 가 출력한다.
# 승인 실행 Lambda SG 에서 오는 443 만 허용한다. IncidentOps 를 먼저 지우면 이 규칙만 사라진다.
resource "aws_vpc_security_group_ingress_rule" "cluster_from_approval_executor" {
  count                        = var.enable_approval_executor ? 1 : 0
  security_group_id            = local.pg_cluster_sg_id
  description                  = "EKS API from IncidentOps approval executor Lambda"
  referenced_security_group_id = aws_security_group.approval_executor[0].id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}
