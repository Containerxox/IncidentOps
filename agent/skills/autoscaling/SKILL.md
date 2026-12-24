---
name: incidentops-autoscaling
description: Runbook for Parking Guardian autoscaling faults. Use only when the IncidentOps fault_class is keda-max (inference-worker at maxReplicaCount with SQS backlog), keda-error (KEDA cannot read the SQS queue metric), or karpenter-limit (NodePool limit reached with unschedulable Pods). Covers SQS FIFO parallelism, NodePool headroom, quota and cost checks. Do not use for Pod crash or OOM, node health, HTTP 5xx, frontend probe, or end-to-end latency incidents.
---

# 자동 확장 장애 런북

## 1. 적용 대상
- `keda-max`: Worker가 최대 개수까지 늘고 모두 Ready인데 큐가 쌓인다. `workload`는 `inference-worker`다.
- `keda-error`: KEDA가 큐 값을 계속 읽지 못한다. `workload`는 `inference-worker`다.
- `karpenter-limit`: NodePool 한도에 닿았고 배치하지 못한 Pod가 있다. `workload`는 NodePool 이름(`general`, `inference`)이다.

## 2. 필요한 증거
| 장애 | 증거 파일 | 지표 |
|---|---|---|
| `keda-max` | `scaledobject`, `pods`, `loki_app`, `loki_keda`, `changes` | `queue_messages`, `queue_depth_age_seconds`, `oldest_open_job_age_seconds`, `queue_wait_p95`, `worker_messages_rate`, `hpa_current`, `hpa_max`, `ready_replicas` |
| `keda-error` | `scaledobject`, `loki_keda`, `pods`, `events`, `changes` | `ready_replicas`, `oldest_open_job_age_seconds`, `scaler_errors_15m`, `object_errors_15m`, `scaler_active`, `scaler_latency_seconds`, `queue_messages`, `sqs_api_errors_15m` |
| `karpenter-limit` | `nodepools`, `pending_pods`, `loki_karpenter`, `changes` | `nodepool_usage`, `nodepool_limit`, `unschedulable_pods`, `pending_pods` |

**증거에 없어서 따로 확인할 것**
- keda-max의 NodePool 여유: 이 조사 권한으로는 NodePool(CRD)을 읽을 수 없고, keda-max 증거에도 `nodepools`가 없다. "확인 못 함"으로 쓰고 [운영자 확인] 항목으로 남긴다.
- SQS의 가장 오래된 메시지 나이, DLQ 깊이: CloudWatch에서 읽기 전용으로 확인한다. 큐 이름은 조사 요청의 AWS 리소스 힌트를 쓴다. 힌트가 없으면 이름을 추측하지 않고 "확인 못 함"으로 쓴다.
- EC2 vCPU 쿼터, 예상 비용: 확인하지 못하면 운영자 확인 항목으로 적는다.

**현재 상태 조회 범위**
- ScaledObject·NodePool·NodeClaim·HPA는 이 조사 권한으로 직접 조회할 수 없다. 이 리소스의 상태는 Collector 증거(`scaledobject`, `nodepools`)와 증거의 지표를 근거로 쓰고, "장애 당시 값"으로 표시한다.
- 현재 상태는 Deployment `inference-worker`의 replicas·readyReplicas, Pod 목록, CloudWatch SQS 지표로만 확인한다.

## 3. 조사 순서
1. `queue_depth_age_seconds`로 큐 측정이 최신인지 확인한다. 오래됐으면 큐 값을 근거로 쓰지 않는다.
2. `queue_messages`의 state를 나눠 읽는다: `visible`(대기), `not_visible`(처리 중), `delayed`(지연).
3. 확장 상태(`hpa_current`/`hpa_max`, Ready 수)와 `scaledobject` 조건을 읽는다.
4. 처리 능력을 본다: `worker_messages_rate`의 outcome별 값, Worker 로그의 오류와 처리 시간.
5. 컨트롤러 로그(`loki_keda` 또는 `loki_karpenter`)에서 첫 오류를 찾는다.
6. 현재 큐(CloudWatch SQS)와 Deployment `inference-worker`의 Ready 수를 다시 확인한다. 이미 줄고 있으면 조치하지 않는다. ScaledObject의 현재 조건은 확인할 수 없으므로 증거 값과 구분해 쓴다.

## 4. 원인별 판단 기준
### 4-1. keda-max
SQS FIFO는 같은 메시지 그룹을 순서대로 하나씩 처리한다. 그래서 **동시에 처리할 수 있는 수는 활성 메시지 그룹(장비) 수를 넘지 못한다.** Worker를 더 늘려도 효과가 없을 수 있다.
| 원인 | 모두 확인돼야 하는 관측값 |
|---|---|
| FIFO 그룹 병목 | `not_visible`이 Ready Worker 수보다 적은데 `visible`이 쌓여 있다. 최근 처리 로그가 Worker 수보다 적은 장비에 몰려 있다. 대기 중인 메시지의 그룹은 직접 볼 수 없으므로 이 부분은 "추정"으로 적는다 |
| 처리 능력 부족 | 모든 Worker가 메시지를 처리 중이고(`not_visible`이 Ready Worker 수 이상) 오류 없이 처리한다. 유입이 처리량보다 크고, 처리를 기다리는 그룹이 Worker보다 많다 |
| 처리 시간 증가 | 유입은 비슷한데 Worker의 작업당 시간이 늘었다. 최근 이미지·설정 변경 또는 의존성 지연이 있다 |
| 처리 실패 반복 | `worker_messages_rate`에서 실패·재시도 결과가 늘었거나 DLQ가 증가한다 |
| 일시적인 급증 | 유입이 이미 줄었고 현재 큐가 감소 중이다 |

### 4-2. keda-error
| 원인 | 모두 확인돼야 하는 관측값 |
|---|---|
| 권한 오류 | KEDA 로그에 AccessDenied·인증 실패가 있다 |
| ScaledObject 설정 오류 | 로그가 trigger 설정·큐 주소·인증 참조 문제를 가리키고, 최근 Config 변경이 있다 |
| SQS·네트워크 일시 오류 | timeout·5xx·throttling이고, 현재는 성공하거나 relay의 `sqs_api_errors_15m`도 함께 늘었다 |
- **영향은 현재 Worker 수로 나눠 적는다.**
  - Worker가 1개 이상: KEDA가 fallback 개수(현재 설정 1개)를 유지하므로 처리는 느리게라도 이어진다.
  - Worker가 0개: fallback은 0개에서 1개로 늘리지 못한다. **큐에 메시지가 쌓여도 처리가 시작되지 않는 정지 상태**이므로 긴급으로 보고한다.

### 4-3. karpenter-limit
| 원인 | 모두 확인돼야 하는 관측값 |
|---|---|
| 필요한 증가인데 한도가 작음 | 배치 대기 Pod가 모두 정상적인 확장·배포로 생겼고, 사용량이 한도에 닿았다. vCPU 쿼터에 여유가 있다 |
| 불필요한 Pod가 자리를 차지함 | 반복 실패하거나 잘못 늘어난 Pod가 한도를 쓰고 있다 |
| 계정 쿼터 도달 | Karpenter 로그에 VcpuLimitExceeded 등 AWS 쿼터 오류가 있다 |
| 배치 조건 불일치 | 대기 이유가 한도가 아니라 taint·affinity·자원 요청 불일치다 |

## 5. 필수 조치
- 아래 표의 "Config PR"은 모두 [운영자 직접]이다. PR을 자동으로 만들거나 병합하지 않는다.
| 원인 | 권고해야 하는 조치 | 완화·해결 |
|---|---|---|
| FIFO 그룹 병목 | Worker를 늘리지 않는다. 그룹별 유입과 처리 시간 확인을 개발팀에 요청 | 추가 조사 |
| 처리 능력 부족 | 최대 Worker 수 상향을 제안한다. 단, NodePool에 새 Worker와 롤링용 1개가 들어갈 여유가 현재 확인될 때만. 이 조사 권한으로는 NodePool 여유를 확인할 수 없으므로 자동 조치로 제안하지 않고 [운영자 직접]으로 적는다 | 처리 능력 확대 |
| 처리 시간 증가 | 느려진 원인(이미지·설정·의존성)을 먼저 해결하도록 제안. 코드 문제면 개발팀 요청 | 추가 조사 |
| 처리 실패 반복 | 실패 원인과 DLQ 확인을 운영자·개발팀에 요청 | 추가 조사 |
| 일시적인 급증 | 조치 없음. 관찰 | — |
| 권한 오류 | KEDA 역할과 SQS 권한 점검을 운영자에게 요청 | 운영자 작업 |
| ScaledObject 설정 오류 | 잘못된 항목을 고치는 Config PR. 큐 주소 원본(`config.env`) 문제면 운영자에게 보고 | 근본 해결 |
| SQS·네트워크 일시 오류 | 조치 없음. 계속되면 운영자 점검 | — |
| 필요한 증가인데 한도가 작음 | 해당 NodePool 한도 상향 PR. 늘어나는 vCPU·노드 수와 비용 증가를 적는다 | 처리 능력 확대 |
| 불필요한 Pod가 자리를 차지함 | 그 workload의 원인을 해결하도록 보고. 한도는 올리지 않는다 | 추가 조사 |
| 계정 쿼터 도달, 배치 조건 불일치 | 쿼터 증가 요청 또는 배치 설정 검토를 운영자에게 요청 | 운영자 작업 |

- 최대 Worker 수와 NodePool 한도는 짝이다. **둘 다 바꿔야 하면** 서로 다른 파일·앱이므로 [운영자 직접]으로 표시한다. 하나만 먼저 바꾸면 새 Worker가 Pending이 된다.

## 6. 금지 조치와 이유
| 금지 | 이유 |
|---|---|
| FIFO 그룹 병목에 Worker 증가 | 같은 그룹은 순서대로 처리하므로 처리량이 늘지 않고 비용만 는다 |
| 정상 Worker 삭제 | 처리 중인 메시지가 다시 대기해야 하고 적체가 심해진다 |
| 큐 비우기(purge)·메시지 삭제 | 접수된 작업이 사라진다 |
| NodePool 여유를 확인하지 않은 최대 개수 상향 | 새 Worker가 Pending으로 남고 다음 배포도 막힐 수 있다 |
| 쿼터·비용 확인 없는 NodePool 한도 상향 | 노드가 만들어지지 않거나 예상하지 못한 비용이 생긴다 |
| 권한 오류를 넓은 권한 부여로 해결 | 최소 권한 원칙이 깨진다. 필요한 작업과 리소스만 적는다 |

## 7. 자동 복구 가능 범위
자동 확장 장애에는 자동 복구가 없다. 조사와 권고만 한다.
| 장애 | Pod 삭제 | 분류 | 수동 조치 |
|---|---|---|---|
| `keda-max` | 금지 | 수동 | ScaledObject 최대 개수, NodePool 여유 확인 |
| `keda-error` | 금지 | 수동 | KEDA 권한, ScaledObject 설정 |
| `karpenter-limit` | 금지 | 수동 | NodePool 한도, vCPU 쿼터·비용 확인 |
## 8. 복구 검증 방법
- 실제 확인은 Evidence Collector가 한다. 아래 기준을 결과의 8번 항목에 적는다.
- Config PR: Argo CD가 병합 커밋을 동기화한다. keda-max·keda-error는 Deployment도 정상이어야 한다.
- keda-max: 대기 메시지가 기준 아래로 내려가고 `oldest_open_job_age_seconds`가 줄어든다.
- keda-error: `object_errors_15m`이 더 늘지 않고 ScaledObject의 Ready 조건이 True다.
- karpenter-limit: 배치 대기 Pod가 없어지고 해당 workload가 Ready가 된다.
- 롤백: 이전 값으로 되돌리는 PR이다. 한도를 낮추기 전에 실행 중인 Pod 수를 확인하고 별도 승인을 받는다.
