---
name: incidentops-application
description: Runbook for Parking Guardian service-level faults. Use only when the IncidentOps fault_class is http-probe (frontend blackbox probe failing while Pods are Ready) or signal with workload backend (HTTP 5xx error ratio) or workload pipeline (end-to-end judgement latency p95). Covers per-route error analysis, latency stage breakdown, small-sample caution, and read-only RDS and SQS CloudWatch checks. Do not use for Pod OOM, crash, image pull, node, KEDA, or NodePool incidents.
---

# 서비스 신호 런북

## 1. 적용 대상
- `http-probe`: frontend의 Pod는 정상으로 보이는데 클러스터 내부 HTTP 검사가 실패한다.
- `signal/backend`: backend의 HTTP 5xx 비율이 높다.
- `signal/pipeline`: 접수부터 판정 저장까지의 p95 시간이 길다. `pipeline`은 Deployment가 아니라 처리 경로 이름이다. 증거는 `inference-worker`와 `relay`에서 모았다.

## 2. 필요한 증거
| 장애 | 증거 파일 | 지표 |
|---|---|---|
| `http-probe` | `deployment`, `pods`, `events`, `loki_app`, `changes` | `probe_success`, `probe_duration`, `ready_replicas`, `available_replicas` |
| `signal/backend` | `loki_app`, `deployment`, `pods`, `events`, `changes` | `route_requests_5m`, `route_5xx_5m`, `route_5xx_ratio`, `overall_requests_5m`, `overall_5xx_5m`, `overall_5xx_ratio` |
| `signal/pipeline` | `deployment.inference-worker`, `deployment.relay`, `pods.inference-worker`, `loki_app.inference-worker`, `loki_app.relay`, `notes`, `changes` | `e2e_p95`, `e2e_count_5m`, `queue_wait_p95`, `worker_process_p95`, `inference_stage_p95`, `relay_publish_delay_p95`, `oldest_pending_publish_age_seconds`, `queue_messages`, `jobs_by_status` |

**CloudWatch에서 읽기 전용으로 확인할 것(필요할 때만)**
- RDS: `CPUUtilization`, `DatabaseConnections`, `FreeStorageSpace`, `FreeableMemory`, `ReadLatency`, `WriteLatency`
- SQS: `ApproximateAgeOfOldestMessage`, `ApproximateNumberOfMessagesVisible`, DLQ의 메시지 수
- 리소스 이름은 조사 요청의 AWS 리소스 힌트를 쓴다. 힌트가 없거나 조회할 수 없으면 "확인 못 함"으로 쓴다.
- `oldest_open_job_age_seconds`(DB 기준)와 `ApproximateAgeOfOldestMessage`(SQS 기준)는 다른 지표다. 섞지 않는다.

## 3. 조사 순서
### 3-1. http-probe
1. `probe_success`와 `probe_duration`으로 실패인지 지연인지 본다.
2. frontend가 Ready인지, 재시작했는지 확인한다.
3. `loki_app`에서 검사 요청의 응답 코드와 nginx 오류를 찾는다. 검사 요청 기록이 아예 없으면 요청이 Pod에 닿지 않은 것이다.
4. 배포 이력에서 frontend 이미지·설정 변경을 찾는다.

### 3-2. signal/backend
1. 전체 요청 수와 5xx 수를 먼저 본다.
2. route별로 요청 수, 5xx 수, 비율을 본다. **5분 요청이 20건 미만인 route의 비율은 "표본 부족"으로 적고 순위를 매기지 않는다.**
3. 5xx가 많은 route와 같은 시각의 error 로그를 연결해 첫 오류를 찾는다.
4. 오류가 DB·S3·SQS를 가리키면 CloudWatch를 확인한다.

### 3-3. signal/pipeline
1. `e2e_count_5m`으로 표본 수를 확인한다. 표본이 적으면 p95를 확정 근거로 쓰지 않는다.
2. 구간을 나눠 본다: 게시(`relay_publish_delay_p95`) → 큐 대기(`queue_wait_p95`) → Worker 처리(`worker_process_p95`) → 추론 단계(`inference_stage_p95`).
3. 가장 긴 구간의 로그와 의존성을 확인한다. 구간별 p95를 더해 전체 p95로 쓰지 않는다. 서로 다른 작업의 값일 수 있기 때문이다.

## 4. 원인별 판단 기준
### 4-1. http-probe
| 원인 | 모두 확인돼야 하는 관측값 |
|---|---|
| 새 이미지의 정적 파일·설정 오류 | 검사 경로가 4xx·5xx로 응답하고, frontend 이미지 변경 뒤에 시작됐으며, 이전 이미지에서는 정상이었다 |
| nginx 설정 오류 | nginx 오류 로그가 설정·경로를 가리키고, 설정 변경이 있다 |
| 요청이 Pod에 닿지 않음 | Pod는 Ready인데 검사 요청 기록이 없다. Service·네트워크·검사 도구를 확인해야 한다 |
| 응답 지연 | 응답은 하지만 검사 제한 시간을 넘는다 |

### 4-2. signal/backend
| 원인 | 모두 확인돼야 하는 관측값 |
|---|---|
| DB 문제 | 로그에 DB 연결·timeout 오류가 있고, 여러 route에서 함께 난다. RDS 지표가 같은 시각에 나빠졌다 |
| S3·SQS 문제 | 로그가 S3·SQS 오류를 가리키고, 사진 접수 관련 route에 몰린다 |
| 새 버전 결함 | 배포 뒤 특정 route에서 같은 코드 예외가 반복된다 |
| 부하 과다 | 요청이 늘고 여러 route가 함께 느려지거나 실패한다. 자원·연결 한도에 닿은 근거가 있다 |

### 4-3. signal/pipeline
| 원인 | 모두 확인돼야 하는 관측값 |
|---|---|
| 큐 대기 | `queue_wait_p95`가 전체 시간의 대부분이고 대기 메시지가 있다. Worker 기동 지연과 처리 능력 부족을 구분한다 |
| 추론 지연 | `inference_stage_p95`의 특정 단계가 길다. Worker 자원과 최근 변경을 확인한다 |
| 의존성 지연 | Worker 처리 시간은 긴데 추론은 정상이고, DB·S3 지연 기록이 있다 |
| 게시 지연 | `oldest_pending_publish_age_seconds`나 게시 지연이 크다. relay 로그에 SQS 게시 오류가 있다 |

관측값이 모두 맞는 행이 없으면 미분류로 둔다.

## 5. 필수 조치
- 아래 표의 "Config PR"은 모두 [운영자 직접]이다. PR을 자동으로 만들거나 병합하지 않는다.
| 원인 | 권고해야 하는 조치 | 완화·해결 |
|---|---|---|
| 새 이미지의 정적 파일·설정 오류 | 정상 동작이 확인된 frontend 태그로 되돌리는 Config PR과 개발팀 수정 요청 | 임시 완화 |
| nginx 설정 오류 | `nginx.conf`는 base 파일이므로 수정할 항목을 운영자에게 보고 | 운영자 작업 |
| 요청이 Pod에 닿지 않음, 응답 지연 | Service·네트워크·검사 설정과 지연 원인 점검을 운영자에게 보고 | 추가 조사 |
| 새 버전 결함 | 결함 route, 예외, 시작 시각을 개발팀에 전달. 이미지 복귀 여부는 운영자가 판단 | 개발팀 요청 |
| DB 문제, S3·SQS 문제, 의존성 지연, 게시 지연 | 확인한 지표와 시각을 적어 운영자에게 점검 요청 | 운영자 작업 |
| 부하 과다, 큐 대기 | 확장 상태와 병목 확인을 운영자에게 요청 | 추가 조사 |
| 추론 지연 | 느린 단계와 비교 기준을 개발팀에 전달 | 개발팀 요청 |

- `signal` 사건에는 자동 복구가 없다. 원인과 개선 제안만 보고한다.

## 6. 금지 조치와 이유
| 금지 | 이유 |
|---|---|
| signal 사건에 Pod 삭제·PR 병합을 자동 조치로 제안 | 서비스 신호는 결과일 뿐이라 대상을 확정할 수 없고, 승인 실행 Lambda도 거부한다 |
| http-probe에서 Ready인 frontend Pod 삭제 | 정상 Pod라 삭제가 거부되고, 새 Pod도 같은 이미지와 설정을 쓴다 |
| 적은 표본의 비율로 원인 확정 | 2건 중 1건 실패도 50%로 보여 잘못된 결론이 나온다 |
| RDS·SQS 설정 변경이나 재시작을 자동 조치로 제안 | AWS 인프라는 복구 대상이 아니다. 데이터 손실과 서비스 중단 위험이 있다 |
| DLQ 메시지 삭제·일괄 재처리 제안 | 접수된 작업이 사라지거나 중복 처리될 수 있다. 절차에 따라 운영자가 판단한다 |

## 7. 자동 복구 가능 범위
서비스 신호 장애에는 자동 복구가 없다. 조사와 권고만 한다.
| 장애 | Pod 삭제 | 분류 | 수동 조치 |
|---|---|---|---|
| `http-probe` | 금지 | 수동 | frontend 태그·설정, Service·네트워크 점검 |
| `signal/backend` | 금지 | 분석만 | 원인별 점검(운영자·개발팀) |
| `signal/pipeline` | 금지 | 분석만 | 병목 구간 점검(운영자·개발팀) |
## 8. 복구 검증 방법
- http-probe: 실제 확인은 Evidence Collector가 한다. Argo CD가 병합 커밋을 동기화하고 frontend 롤링 업데이트가 끝난 뒤 `probe_success`가 1로 돌아오고 알림이 해소된다.
- signal/backend: 5xx 비율이 기준 아래로 돌아오고 알림이 해소된다. 요청이 없어서 해소된 것인지 요청 수도 함께 본다.
- signal/pipeline: p95가 기준 아래로 돌아오고 대기 메시지가 줄어든다. 완료 건수가 있어야 의미가 있다.
- signal은 승인 실행 기록이 없으므로 Collector의 자동 복구 확인은 시작되지 않는다. 알림 해소와 위 값을 운영자가 확인하도록 적는다.
