# Collector 이미지 저장소(TF-IO). 이미지 pull 은 PG 노드 역할의 ECR 읽기 권한으로 한다(Collector 역할에는 ECR 권한이 없다).
resource "aws_ecr_repository" "collector" {
  count = var.enable_collector ? 1 : 0
  name  = "incidentops/collector"

  image_tag_mutability = "IMMUTABLE" # 같은 태그를 다른 이미지로 덮어쓰지 않는다(배포 이미지 추적)

  image_scanning_configuration {
    scan_on_push = true # 기본 스캔(무료)
  }

  encryption_configuration {
    encryption_type = "AES256"
  }

  # 이미지가 남아 있으면 삭제가 실패한다. 지우기 전에 사용자가 이미지 목록을 확인하고 비운다(L6 문서 §삭제).
  force_delete = false
}

# 최근 5개만 남긴다(저장 비용 제한)
resource "aws_ecr_lifecycle_policy" "collector" {
  count      = var.enable_collector ? 1 : 0
  repository = aws_ecr_repository.collector[0].name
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
