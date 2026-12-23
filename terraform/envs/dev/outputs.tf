# 수동 구성(CON)에 넘길 값. ARN·이름만 있고 비밀값은 없다.
# 계정 ID 가 들어 있으므로 출력 결과를 문서·대화·Git 에 옮기지 않는다(콘솔 입력에만 쓴다).

output "evidence_bucket_arn" {
  description = "Ops Agent 역할의 S3 인라인 정책(CON)에 쓴다: incidents/* GetObject, ListBucket(prefix incidents/)"
  value       = aws_s3_bucket.evidence.arn
}

output "evidence_summary_log_group" {
  description = "Collector 의 IO_LOG_GROUP"
  value       = aws_cloudwatch_log_group.evidence_summary.name
}

output "collector_ecr_repository_url" {
  description = "Collector 이미지 push 대상(L9)"
  value       = aws_ecr_repository.collector.repository_url # 상시 보존(P2)
}

output "collector_role_arn" {
  description = "Collector Pod Identity 역할(연결은 이 스택이 만든다. CON 입력 없음)"
  value       = var.enable_collector ? aws_iam_role.collector[0].arn : null
}

output "event_handler_function_arn" {
  description = "EventBridge 규칙(CON)의 대상"
  value       = var.enable_event_handler ? aws_lambda_function.event_handler[0].arn : null
}

output "approval_executor_function_arn" {
  description = "Kiro 인스턴스 역할(CON)의 lambda:InvokeFunction 리소스. 이 함수 하나만 허용한다"
  value       = var.enable_approval_executor ? aws_lambda_function.approval_executor[0].arn : null
}

output "approval_executor_role_arn" {
  description = "EKS access entry(CON)의 주체. kubernetesGroups = [approval_executor_k8s_group], access policy 는 연결하지 않는다"
  value       = var.enable_approval_executor ? aws_iam_role.approval_executor[0].arn : null
}

output "approval_executor_k8s_group" {
  description = "access entry 의 Kubernetes 그룹. k8s/rbac/approval-executor.yaml 의 RoleBinding subject 와 같아야 한다"
  value       = "incidentops-approval-executor"
}

output "kiro_instance_id" {
  description = "Kiro 호스트. SSM Session Manager 접속 대상(설치·Kiro 로그인)"
  value       = var.enable_kiro_host ? aws_instance.kiro[0].id : null
}

output "kiro_role_arn" {
  description = "Kiro 인스턴스 역할. EKS access entry 는 이 스택이 만든다(kiro_host.tf, view·parking-guardian)"
  value       = var.enable_kiro_host ? aws_iam_role.kiro[0].arn : null
}

output "kiro_ssm_document_name" {
  description = "L4 가 부르는 SSM 문서(이 스택 소유)"
  value       = var.enable_kiro_host ? aws_ssm_document.kiro_run[0].name : null
}
