# Kiro 복구 Runbook: karpenter-limit

## 복구 분기
| 근본 원인 유형 | 조치 | 적용 조건 | 보류 조건 | 복구 확인 |
|---|---|---|---|---|
| `config_error` | `config_pr` | NodePool 한도 값이 잘못됐고, 계정 vCPU 쿼터 안의 올바른 값이 조사 결과나 증거에 있다. 이 NodePool 패치만 바꾼다 | 쿼터를 넘는 값, 근거 없는 값 | 대기 Pod 가 노드를 받음(노드 생성) |
| `capacity` | `none` | — | 쿼터 증설·비용 판단은 운영자 작업으로 적는다 | — |
| `unclassified` | `none` | — | 항상 보고만 | — |
