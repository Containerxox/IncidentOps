# DevOps Agent 조사 이벤트 -> L4. 규칙은 기본 비활성이다(event_rule_enabled=true 로 바꿔 apply 해야 호출된다).
# 방식 A(T3 실측: Created·In Progress·Completed 수신). 완료 계열의 분기는 L4 코드가 한다.

resource "aws_cloudwatch_event_rule" "investigation" {
  count       = var.enable_event_handler ? 1 : 0
  name        = "${var.name_prefix}-investigation"
  description = "IncidentOps: DevOps Agent investigation events to L4"
  state       = var.event_rule_enabled ? "ENABLED" : "DISABLED"

  event_pattern = jsonencode({
    source      = ["aws.aidevops"]
    detail-type = [{ prefix = "Investigation " }]
    detail      = { metadata = { agent_space_id = [var.agent_space_id] } }
  })
}

resource "aws_cloudwatch_event_target" "investigation" {
  count = var.enable_event_handler ? 1 : 0
  rule  = aws_cloudwatch_event_rule.investigation[0].name
  arn   = aws_lambda_function.event_handler[0].arn
}

resource "aws_lambda_permission" "investigation" {
  count         = var.enable_event_handler ? 1 : 0
  statement_id  = "incidentops-eventbridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.event_handler[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.investigation[0].arn
}
