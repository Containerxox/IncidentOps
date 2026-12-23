# Kiro 복구 Runbook: crash

## 복구 분기
| 근본 원인 유형 | 조치 | 적용 조건 | 보류 조건 | 복구 확인 |
|---|---|---|---|---|
| `config_regression` | `config_pr` | 회귀를 만든 변경(환경변수, 태그, 자원)과 직전 값이 증거에 있다. 대상 이미지는 frontend·inference-worker, 패치는 이 워크로드의 Deployment 만 | 비밀 값 자체가 문제다. 공유 이미지다 | Ready Pod 회복, 재시작 증가가 멈춤 |
| `recovered_waiting` | `pod_delete` | 원인이 해소됐다는 증거가 있고, 같은 Deployment 에 Ready Pod 가 0개다. 대상 Pod 이름·UID 가 같고 Ready 가 아니다 | 원인이 아직 진행 중이다. 다른 Ready Pod 가 있다(재시작 대기를 기다린다) | 새 Pod Ready |
| `code_defect` | `none` | — | 재시작 제안 금지. 개발팀 요청으로 넘긴다 | — |
| `dependency` | `none` | — | 항상 보고만. 의존 서비스 확인을 운영자 작업으로 적는다 | — |
| `unclassified` | `none` | — | 항상 보고만 | — |
