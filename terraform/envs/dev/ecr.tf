# Collector 이미지 저장소(TF-IO). 이미지 pull 은 PG 노드 역할의 ECR 읽기 권한으로 한다(Collector 역할에는 ECR 권한이 없다).
# 2026-12-23 변경(P2 (나), 사용자 결정): enable_collector 와 분리해 **상시 보존**한다.
#   이유: Dev 를 지울 때마다 enable_collector=false 를 apply 해야 한다(ESO 교차 정책을 먼저 떼야 함). 저장소가 같은 스위치에 묶여 있으면
#   이미지도 매일 지우고 다시 push 해야 하고, 배포 digest(Config PR-3a)가 날마다 바뀔 위험이 있다. 보존하면 digest 가 고정된다.
#   Dev 삭제 절차의 삭제 대상이 아니다. 저장 비용은 이미지 크기 기준 GB-월 단가로만 생긴다.
#   prevent_destroy: 스위치 변경·코드 실수로 plan 에 삭제가 나타나면 apply 전에 오류로 멈춘다. TF-IO 를 완전히 정리하는 마지막 날에만 이 줄을 지운다.
resource "aws_ecr_repository" "collector" {
  name = "incidentops/collector"

  image_tag_mutability = "IMMUTABLE" # 같은 태그를 다른 이미지로 덮어쓰지 않는다(배포 이미지 추적)

  image_scanning_configuration {
    scan_on_push = true # 기본 스캔(무료)
  }

  encryption_configuration {
    encryption_type = "AES256"
  }

  # 이미지가 남아 있으면 삭제가 실패한다. 지우기 전에 사용자가 이미지 목록을 확인하고 비운다(L6 문서 §삭제).
  force_delete = false

  lifecycle {
    prevent_destroy = true
  }
}

# 최근 5개만 남긴다(저장 비용 제한)
resource "aws_ecr_lifecycle_policy" "collector" {
  repository = aws_ecr_repository.collector.name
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
