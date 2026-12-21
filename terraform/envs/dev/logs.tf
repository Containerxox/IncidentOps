# 로그 그룹(TF-IO). 구성 요소를 꺼도 유지한다(조사 기록 보존). 비밀값은 어느 로그에도 쓰지 않는다(각 코드의 마스킹).

locals {
  event_handler_name     = "${var.name_prefix}-event-handler"
  approval_executor_name = "${var.name_prefix}-approval-executor"
}

# 증거 요약(Collector 가 PutLogEvents 로 쓴다)
resource "aws_cloudwatch_log_group" "evidence_summary" {
  name              = "/incidentops/dev/evidence-summary"
  retention_in_days = var.log_retention_days.evidence_summary
}

# Collector 가 쓰는 스트림. Collector 에는 CreateLogStream 권한이 없다(이 스트림에 PutLogEvents 만)
resource "aws_cloudwatch_log_stream" "collector" {
  count          = var.enable_collector ? 1 : 0
  name           = "collector"
  log_group_name = aws_cloudwatch_log_group.evidence_summary.name
}

# Lambda 로그 그룹을 먼저 만든다. 만들지 않으면 Lambda 가 보존 기간 무기한으로 자동 생성하고 destroy 때 지워지지 않는다.
# Lambda 실행 역할에는 CreateLogGroup 을 주지 않는다.
resource "aws_cloudwatch_log_group" "event_handler" {
  name              = "/aws/lambda/${local.event_handler_name}"
  retention_in_days = var.log_retention_days.lambda
}

resource "aws_cloudwatch_log_group" "approval_executor" {
  name              = "/aws/lambda/${local.approval_executor_name}"
  retention_in_days = var.log_retention_days.lambda
}
