# scenarios (장애 주입과 결과)

- 결과는 시험 조건과 원본 기록을 함께 보존한다. 마스킹하지 않은 원본은 `results/raw/`에 두며, 이 경로는 Git에서 제외한다.

| 구분 | 시나리오 | 주입 방법(예정) | 기대 fault_class | 기대 복구 | 단계 |
|---|---|---|---|---|---|
| 필수 | Memory limit 오설정 | Dev overlay limit 축소 | oom | Config PR | 9 |
| 필수 | 메모리 누수 | 테스트 워크로드 | oom(누수) | Pod 삭제와 개발팀 보고 | 9 |
| 필수 | 이미지 태그 오류 | 존재하지 않는 태그 | image-pull | Config PR | 9 |
| 필수 | KEDA max 오설정 | maxReplicaCount 축소와 큐 적체 | keda-* | Config PR | 9 |
| 후순위 | 환경변수 오류 | 잘못된 값(예: `INFERENCE_BACKEND`) | crash | Config PR | 10 |
| 후순위 | Readiness 오설정 | probe 경로나 임계값 오류 | not-ready | Config PR | 10 |

- 측정 항목: 감지 시간, 조사 시작 시간, 보고까지 걸린 시간, 승인부터 복구까지 걸린 시간, 정상화 시간, 사건 수(중복 여부), credits 사용량
