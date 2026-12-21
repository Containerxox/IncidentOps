# 자격 증명·프로필은 코드에 없다. AWS CLI 기본 체인을 쓰고 프로필은 AWS_PROFILE 로 고른다.
# 실행 전 `aws sts get-caller-identity` 로 계정을 확인한다.
provider "aws" {
  region = var.aws_region

  # 모든 리소스에 붙는 태그. Parking Guardian(ManagedBy=terraform)과 구분해 정리 대상을 찾는다.
  default_tags {
    tags = {
      Project     = "incidentops"
      Environment = "dev"
      ManagedBy   = "terraform-incidentops"
    }
  }
}
