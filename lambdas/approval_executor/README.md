# lambdas/approval_executor (승인 실행 Lambda)

- 단계: 8. **아직 코드가 없다.**
- 역할: 실제 복구 권한을 가진 유일한 구성 요소다. Kiro Crew와 IAM 수준에서 분리한다.
- 입력: Kiro의 Invoke 요청(`INC`, `action_id`만). 그 밖의 값은 신뢰하지 않는다.
- 처리 순서:
  1. 상태 표지를 확인한다(`match_method`).
  2. Slack 스레드를 직접 다시 읽어 승인을 검증한다.
  3. 조치 종류별로 재검증한다.
  4. `actions/<INC>/<action_id>.json`을 조건부로 생성한다.
  5. 실행한다.
  6. 결과를 기록하고 Slack에 보고한다.
- 허용 조치:
  - `delete_pod`: `parking-guardian` 네임스페이스에서 UID 조건을 붙여 삭제한다.
  - `merge_pr`: Approver App이 승인된 SHA에 `incidentops/approval=success`를 기록한 뒤 병합한다.
- 규칙: 매칭 확인(R1), Slack 승인 재검증(R2), PR 병합 전 SHA·diff·허용 경로 재검증(R3), Pod 삭제 전 UID·알림·장애 상태 재검증(R4), 1회 실행 보장(R5)
- 설정: VPC 연결(EKS private endpoint), 예약 동시성 1, 실행 역할의 신뢰 주체는 `lambda.amazonaws.com`만
