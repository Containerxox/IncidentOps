# Kiro 복구 Runbook: keda-max, keda-error

## 복구 분기
| 근본 원인 유형 | 조치 | 적용 조건 | 보류 조건 | 복구 확인 |
|---|---|---|---|---|
| `config_error` | `config_pr` | inference-worker 의 ScaledObject 설정 오류이고, 올바른 값이 조사 결과나 증거에 있다. 그 값만 쓴다 | 새 상한 값을 만들어야 한다. 값의 근거가 없다 | ScaledObject Ready, SQS 적체 해소 |
| `capacity` | `none` | — | 최대 복제본 상향은 비용·노드 한도와 함께 운영자가 정한다 | — |
| `dependency` | `none` | — | SQS·자격 증명 문제는 운영자 작업으로 적는다 | — |
| `unclassified` | `none` | — | 항상 보고만 | — |
