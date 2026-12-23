# Kiro 복구 Runbook: rollout-stalled

## 복구 분기
| 근본 원인 유형 | 조치 | 적용 조건 | 보류 조건 | 복구 확인 |
|---|---|---|---|---|
| `config_regression` | `config_pr` | 새 리비전의 설정 결함과 직전 패치 값이 증거에 있다. 이 워크로드의 Deployment 패치만 되돌린다 | 이미지 변경이 필요하다(이 장애는 이미지 수정을 하지 않는다). 직전 값이 증거에 없다 | rollout 완료(updated = replicas, Ready) |
| `code_defect` | `none` | — | 개발팀 요청으로 넘긴다 | — |
| `capacity` | `none` | — | 노드·쿼터 문제는 운영자 작업으로 적는다 | — |
| `unclassified` | `none` | — | 항상 보고만 | — |
