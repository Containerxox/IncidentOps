# Kiro 복구 Runbook: http-probe

## 복구 분기
| 근본 원인 유형 | 조치 | 적용 조건 | 보류 조건 | 복구 확인 |
|---|---|---|---|---|
| `config_regression` | `config_pr` | frontend 이미지 태그 또는 frontend Deployment 패치의 회귀와 직전 값이 증거에 있다 | 백엔드·도메인·인증서 문제다 | 외부 probe 성공 |
| `dependency` | `none` | — | 백엔드·DNS·인증서 확인을 운영자 작업으로 적는다 | — |
| `unclassified` | `none` | — | 항상 보고만 | — |
