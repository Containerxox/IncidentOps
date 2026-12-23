# Kiro 복구 Runbook: 보고 전용(node-not-ready, node-pressure, signal, 그 밖의 장애)

## 복구 분기
| 근본 원인 유형 | 조치 | 적용 조건 | 보류 조건 | 복구 확인 |
|---|---|---|---|---|
| `capacity` | `none` | — | 항상 보고만. 노드·용량 확인을 운영자 작업으로 적는다 | — |
| `dependency` | `none` | — | 항상 보고만 | — |
| `code_defect` | `none` | — | 개발팀 요청으로 넘긴다 | — |
| `unclassified` | `none` | — | 항상 보고만 | — |
- 이 장애들에는 자동 조치가 없다. Pod 삭제와 Config PR 을 고르지 않는다.
