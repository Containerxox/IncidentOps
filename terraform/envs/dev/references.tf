# 기존 Parking Guardian(TF-PG) 리소스는 읽기만 한다. 여기서 읽은 리소스를 만들거나 바꾸지 않는다.
# 이 읽기 권한(PG State 버킷의 dev/network·dev/cluster key GetObject)은 Terraform 을 실행하는 관리자에게만 필요하다.
# Collector·Lambda·Kiro 역할에는 주지 않는다.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = var.aws_region

  pg_state_bucket = "${var.pg_project_name}-tfstate-${local.account_id}"

  # PG Dev 가 있어야 하는 구성 요소가 하나라도 켜졌을 때만 PG State 를 읽는다.
  # 그래서 PG Dev 를 지운 뒤에도 증거 버킷·로그 그룹만 남긴 IncidentOps 는 plan 할 수 있다.
  need_pg = var.enable_collector || var.enable_event_handler || var.enable_approval_executor || var.enable_kiro_host || var.enable_listener

  need_lambda_sg = var.enable_event_handler || var.enable_approval_executor
}

# network 스택 출력: vpc_id, private_app_subnet_ids
data "terraform_remote_state" "network" {
  count   = local.need_pg ? 1 : 0
  backend = "s3"

  config = {
    bucket = local.pg_state_bucket
    key    = "dev/network/terraform.tfstate"
    region = var.aws_region
  }
}

# cluster 스택 출력: cluster_name, cluster_endpoint, cluster_certificate_authority_data, cluster_security_group_id
data "terraform_remote_state" "cluster" {
  count   = local.need_pg ? 1 : 0
  backend = "s3"

  config = {
    bucket = local.pg_state_bucket
    key    = "dev/cluster/terraform.tfstate"
    region = var.aws_region
  }
}

# ESO 역할(TF-PG platform 스택 소유). 이름으로 조회만 하고 인라인 정책 하나만 붙인다(I11, eso_policy.tf).
data "aws_iam_role" "eso" {
  count = var.enable_collector ? 1 : 0
  name  = "pg-dev-eso"
}

locals {
  pg_vpc_id             = local.need_pg ? data.terraform_remote_state.network[0].outputs.vpc_id : null
  pg_private_subnet_ids = local.need_pg ? data.terraform_remote_state.network[0].outputs.private_app_subnet_ids : []
  pg_cluster_name       = local.need_pg ? data.terraform_remote_state.cluster[0].outputs.cluster_name : null
  pg_cluster_endpoint   = local.need_pg ? data.terraform_remote_state.cluster[0].outputs.cluster_endpoint : null
  pg_cluster_ca_data    = local.need_pg ? data.terraform_remote_state.cluster[0].outputs.cluster_certificate_authority_data : null
  pg_cluster_sg_id      = local.need_pg ? data.terraform_remote_state.cluster[0].outputs.cluster_security_group_id : null

  # 비밀 ARN 패턴: Secrets Manager 가 이름 뒤에 붙이는 "-" + 6자리만 허용한다(다른 이름으로 넓어지지 않게)
  secret_arn = { for k, n in var.secret_names : k => "arn:${local.partition}:secretsmanager:${local.region}:${local.account_id}:secret:${n}-??????" }
}
