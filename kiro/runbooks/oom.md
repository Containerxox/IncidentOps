# Kiro 복구 Runbook: oom

## 복구 분기
| 근본 원인 유형 | 조치 | 적용 조건 | 보류 조건 | 복구 확인 |
|---|---|---|---|---|
| `memory_leak` | `pod_delete` | 조사 결과가 지정한 Pod 의 이름·UID 가 `in/now.json` 과 같고 Ready 가 아니다. 개발팀 요청(누수 수정)을 함께 적는다 | 대상 Pod 가 Ready 이거나 이미 바뀌었다. 메모리 Limit 상향을 제안하지 않는다(새 값을 만들지 않는다) | 새 Pod Ready, 재시작 횟수 증가가 멈춤. 누수가 남아 있으므로 재발할 수 있다고 적는다 |
| `config_regression` | `config_pr` | 최근 Config 변경으로 Limit 이 줄었고, 직전 값이 증거에 있다. 그 값으로만 되돌린다 | 직전 값이 증거에 없다. 조사 결과에 누수 가능성이 적혀 있다 | OOMKilled 가 다시 생기지 않음 |
| `capacity` | `none` | — | 항상 보고만. 처리량 증가에 맞는 자원 산정을 운영자 작업으로 적는다 | — |
| `unclassified` | `none` | — | 항상 보고만 | — |
- Pod 삭제는 임시 완화다. 누수의 원인은 코드에 있으므로 반드시 `dev_requests` 를 적는다.
