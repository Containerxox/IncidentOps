# Kiro 복구 Runbook: not-ready

## 복구 분기
| 근본 원인 유형 | 조치 | 적용 조건 | 보류 조건 | 복구 확인 |
|---|---|---|---|---|
| `process_hung` | `pod_delete` | 프로세스가 멈췄다는 증거(처리 진행 없음, probe 실패 지속)가 있다. 대상 Pod 이름·UID 가 같고 Ready 가 아니다 | 의존 서비스 장애가 원인이다. 대상이 Ready 이거나 이미 바뀌었다 | 새 Pod Ready |
| `config_regression` | `config_pr` | probe·환경변수·태그 회귀와 직전 값이 증거에 있다 | 직전 값이 증거에 없다. 공유 이미지다 | Ready Pod 회복 |
| `dependency` | `none` | — | 항상 보고만 | — |
| `unclassified` | `none` | — | 항상 보고만 | — |
