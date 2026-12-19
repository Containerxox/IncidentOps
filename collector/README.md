# collector (Evidence Collector)

- 단계: 5. **아직 코드가 없다.**
- 역할: Alertmanager 웹훅을 받아 다음을 처리한다.
  1. 사건 키로 INC를 조회하거나 생성한다.
  2. 증거를 수집하고 마스킹한다.
  3. S3와 CloudWatch Logs에 저장한다.
  4. Slack 사건 스레드를 만든다.
  5. Ops Agent 웹훅을 호출한다.
  6. 조사 시작을 감시한다.
- 입력: Alertmanager 웹훅(Bearer 인증)
- 출력:
  - S3 `state/`, `incidents/`
  - CloudWatch 증거 요약
  - Slack 메시지
  - Ops Agent 웹훅
- 권한: 증거 버킷 Get/Put/List(Delete 없음), 대상 네임스페이스 읽기 전용(secrets 제외), 증거 로그 그룹 PutLogEvents
- 수집 증거: Pod·Deployment·Event, current·previous 로그, Loki 로그(앱·노드), 관련 메트릭, 최근 변경(Argo 이력, Config 커밋)
- 시험 항목: 동시 생성 경합, 412 재시도, 403과 404 구분, 마스킹, 같은 장애 반복 시 INC 1개, 서로 다른 장애 시 INC 2개
