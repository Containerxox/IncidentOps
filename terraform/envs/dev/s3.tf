# 증거·사건 상태·승인 실행 기록 버킷(TF-IO). 구성 요소를 꺼도 유지한다(enable 변수와 무관).
# 키 구조(설계 §8-1):
#   state/counter.json, state/open/...       사건 번호, 열린 사건 표지   (Collector, L4·L5 는 state/open/ 만)
#   incidents/YYYY/MM/INC-xxx/...            증거, agent/ 요약           (Collector, L4 는 agent/ 쓰기만)
#   actions/...                              승인 실행 기록(1회성·감사)  (L5)
#   unmatched/...                            매칭되지 않은 조사          (L4)

resource "aws_s3_bucket" "evidence" {
  # 계정 ID 를 넣지 않는다. 넣으면 Collector 의 마스킹이 이름을 가려 Ops Agent 가 받는 증거 경로(s3://...)가 깨진다.
  # S3 이름은 전 세계에서 하나뿐이다. 다른 계정이 이미 쓰고 있으면 apply 가 실패한다(그때 이름을 바꾼다).
  bucket = "incidentops-evidence-yh"

  # 객체가 남아 있으면 destroy 가 실패한다(증거·감사 기록 보호). 지우려면 백업과 사용자 확인 후 비운다(L6 문서 §삭제).
  force_destroy = false
}

# 공개 접근 차단 4종
resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ACL 비활성화: 객체 소유자는 항상 버킷 소유자
resource "aws_s3_bucket_ownership_controls" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# SSE-S3. KMS 고객 키를 쓰지 않으므로 각 역할에 kms 권한이 필요 없다
resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# 버전 관리: 덮어쓴 상태·기록의 이전 버전을 남긴다(감사, 실수 복구). 조건부 쓰기(If-Match/If-None-Match)와 함께 쓸 수 있다
resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  versioning_configuration {
    status = "Enabled"
  }
}

# TLS 가 아닌 요청 거부. 역할 ARN 허용 목록(Deny)은 두지 않는다:
# CON 역할(Ops Agent, Kiro)을 다시 만들 때마다 정책을 고쳐야 하고, 순서가 꼬이면 버킷이 잠긴다. 범위는 각 역할의 IAM 정책으로 제한한다.
resource "aws_s3_bucket_policy" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })

  depends_on = [aws_s3_bucket_public_access_block.evidence]
}

# Prefix 별 보존(L6 결정 5, 승인 2026-12-20). 일수는 [가정]이다.
#   state/, actions/ : 현재 객체는 만료하지 않는다. 사건 번호, 열린 사건, 1회 실행 보장 기록이 사라지면 중복 실행·번호 재사용이 생긴다.
#                      이전 버전만 90일 뒤 지운다.
#   incidents/, unmatched/ : 현재 객체 180일, 이전 버전 30일.
#   미완료 multipart 업로드: 1일 뒤 정리.
resource "aws_s3_bucket_lifecycle_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  rule {
    id     = "state-keep-current"
    status = "Enabled"
    filter {
      prefix = "state/"
    }
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }

  rule {
    id     = "actions-keep-current"
    status = "Enabled"
    filter {
      prefix = "actions/"
    }
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }

  rule {
    id     = "incidents-expire"
    status = "Enabled"
    filter {
      prefix = "incidents/"
    }
    expiration {
      days = 180
    }
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }

  rule {
    id     = "unmatched-expire"
    status = "Enabled"
    filter {
      prefix = "unmatched/"
    }
    expiration {
      days = 180
    }
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }

  rule {
    id     = "abort-multipart"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  depends_on = [aws_s3_bucket_versioning.evidence]
}
