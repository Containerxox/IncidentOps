# IncidentOps Dev 인프라(TF-IO). 관리 주체 구분은 로컬 문서 OWNERSHIP 을 따른다.
# State 는 Parking Guardian 과 같은 State 버킷의 별도 key 에 둔다. 버킷 이름(계정 ID 포함)은 backend.hcl(Git 제외)로 넣는다.
#   terraform init -backend-config=backend.hcl
terraform {
  required_version = ">= 1.10, < 2.0" # 변수 검증에서 다른 변수를 참조한다(1.9 이상). Infra 와 같은 범위

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0" # Infra 저장소와 같은 주 버전
    }
  }

  backend "s3" {
    key = "incidentops/dev/terraform.tfstate"
  }
}
