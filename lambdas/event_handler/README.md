# lambdas/event_handler (이벤트 처리 Lambda)

- 단계: 4. **아직 코드가 없다.**
- 입력: EventBridge `aws.aidevops` 조사 이벤트(Created, Completed, Failed, Timed Out, Cancelled, Linked, Skipped)
- 처리:
  1. INC를 매칭한다. 방법은 `body`, `webhook_id`, `time`, 미매칭 중 하나다.
  2. `ListJournalRecords`로 조사 요약과 완화 요약(md)을 받아 S3에 저장한다.
  3. 상태 표지에 `task_id`와 `match_method`를 기록한다.
  4. 완료 이벤트면 SSM으로 Kiro를 호출하고, 실패나 시간 초과는 Slack에 직접 보고한다.
- 규칙: `match_method=time`이나 미매칭이면 Kiro에 "보고 전용"으로 전달한다. 조치안은 만들지 않는다([SAFETY_RULES.md](../../docs/SAFETY_RULES.md) R1).
- 권한: [docs/DESIGN.md](../../docs/DESIGN.md) §4
