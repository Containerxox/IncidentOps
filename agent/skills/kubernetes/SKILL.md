---
name: incidentops-kubernetes
description: Runbook for Parking Guardian Deployment and Pod faults. Use only when the IncidentOps fault_class is image-pull, oom, crash, not-ready, or rollout-stalled (ImagePullBackOff, OOMKilled, CrashLoopBackOff, readiness failure, ProgressDeadlineExceeded) for backend, frontend, inference-worker, or relay. Covers evidence, cause criteria, prohibited actions, and which cases are candidates for approval-based Pod restart. Do not use for node, KEDA, Karpenter, HTTP 5xx, latency, or frontend probe incidents.
---

# Deployment·Pod 장애 런북

## 1. 적용 대상
- `fault_class`: `image-pull`, `oom`, `crash`, `not-ready`, `rollout-stalled`
- `workload`: `backend`, `frontend`, `inference-worker`, `relay`
- 알림 규칙이 원인 우선순위를 이미 적용했다. `rollout-stalled`이면 감지 시점에 image-pull·oom·crash·not-ready 조건이 없었다는 뜻이다.

## 2. 필요한 증거
| 장애 | 증거 파일 | 지표 |
|---|---|---|
| `image-pull` | `pods`, `events`, `deployment`, `changes` | `ready_replicas`, `spec_replicas` |
| `oom` | `pods`, `metrics_range`, `logs`, `loki_app`, `deployment`, `changes` | `memory_working_set`, `memory_limit`, `restarts_15m` |
| `crash` | `pods`, `logs`, `loki_app`, `events`, `deployment`, `changes` | `restarts_15m`, `ready_replicas` |
| `not-ready` | `pods`, `events`, `logs`, `loki_app`, `deployment`, `changes` | `ready_replicas`, `available_replicas` |
| `rollout-stalled` | `deployment`, `pods`, `events`, `changes` | `updated_replicas`, `unavailable_replicas`, `generation_lag` |

**증거에 없어서 현재 상태나 저장소에서 확인할 것**
- Pod의 소유자(ReplicaSet·Deployment)
- Config 변경 내용(커밋), 필요하면 애플리케이션 코드
- oom에서 `throughput`의 상태가 정상이 아닐 때의 처리량(frontend는 지표가 없다)

## 3. 조사 순서
1. `pods`에서 문제 컨테이너의 `state`, `lastState`, `exitCode`, `restartCount`를 읽는다.
2. `events`에서 같은 시각의 Warning을 찾는다.
3. `logs`의 `(previous)`를 먼저, 그다음 현재 로그와 `loki_app`을 읽어 **종료 직전 첫 오류**를 찾는다.
4. `changes`에서 장애 전 배포를 찾고, 커밋에서 이 workload의 이미지·자원·probe 변경만 확인한다.
5. 현재 상태에서 같은 사유가 남아 있는지, Pod가 교체됐는지 확인한다.
6. 4절의 해당 장애 표에서 관측값이 **모두** 맞는 행을 고른다. 둘 이상 맞거나 하나도 맞지 않으면 미분류다.

## 4. 원인별 판단 기준
### 4-1. oom
먼저 `lastState.reason`이 `OOMKilled`인지, 어느 컨테이너인지, 최근 재시작했는지 확인한다. 노드 전체 메모리 부족이면 이 컨테이너의 사용량은 Limit보다 낮을 수 있다.
| 원인 | 모두 확인돼야 하는 관측값 | 이 원인이 아닌 신호 |
|---|---|---|
| 메모리 누수 | 낮은 값에서 시작해 한도까지 천천히 오르는 모양이 **2회 이상** 반복된다. 처리량이 일정하거나 줄어도 내려오지 않는다 | 시작하자마자 한도에 닿는다. 부하가 줄면 내려간다 |
| 잘못된 Limit 설정 | 시작 직후나 같은 작업 단계에서 매번 바로 한도에 닿는다. 최근 Limit 감소·이미지 변경이 있거나, 정상 동작에 필요한 양이 Limit보다 크다는 근거가 있다 | 오랜 시간에 걸쳐 천천히 오른다 |
| 정상적인 사용 증가 | 사용량이 처리량·요청량과 함께 오르고 함께 내려간다. 코드·설정 변경이 없다 | 처리량이 그대로인데 오른다 |
| 노드 메모리 부족 | 컨테이너 사용량이 Limit보다 뚜렷이 낮은데 종료됐고, 노드에 메모리 압박·시스템 OOM 기록이 있다 | 사용량이 Limit에 닿았다 |
| 미분류 | 위 네 행 중 관측값이 모두 맞는 행이 없다 | — |

- 처리량 증거는 메모리 누수와 정상적인 사용 증가를 구분할 때 필요하다. 없으면 이 두 행은 고르지 않는다. 인정하는 증거는 셋이다: ① 상승 구간 하나를 처음부터 끝까지 덮고 100줄 제한에 걸리지 않은 `loki_app`의 처리 로그 ② 같은 구간의 CloudWatch 지표(Worker는 SQS `NumberOfMessagesDeleted`) ③ 같은 구간을 덮는 `metrics_range`의 처리량 추이. 5분 평균이고 여러 Pod의 합계이므로, 몇 분 안의 급증이나 Pod 하나의 처리량을 판단하는 근거로는 쓰지 않는다. relay는 다시 보낸 작업만 센다. 일부 구간만 덮으면 증거로 쓰지 않는다. 잘못된 Limit 설정은 처리량 증거가 없어도 고를 수 있다.
- 상승 횟수는 `metrics_range`에서 **다시 낮아졌다가 오른 완전한 모양**만 센다. 창 시작 전에 이미 오르던 구간은 세지 않는다. `restarts_15m`과 횟수가 다르면 그 차이를 적는다.
- 시작 후 1분 안에 한도에 닿으면 30초 간격의 추이에는 잘 보이지 않는다. 종료 시각과 시작 시각의 차이(`pods`의 `lastState`)로 함께 확인한다.

### 4-2. image-pull
| 원인 | 모두 확인돼야 하는 관측값 |
|---|---|
| 없는 태그·잘못된 이름 | 이벤트에 not found·manifest unknown·InvalidImageName. 최근 태그 변경이 있다 |
| 레지스트리 권한 | 이벤트에 denied·unauthorized·403 |
| 레지스트리 접근 실패 | 이벤트에 timeout·connection·rate limit. 같은 태그의 다른 Pod는 정상일 수 있다 |

### 4-3. crash
| 원인 | 모두 확인돼야 하는 관측값 |
|---|---|
| 설정 오류 | 이전 로그의 첫 오류가 설정값·필수 환경변수·인증 정보 누락을 가리킨다. 새 Pod마다 시작 단계에서 같은 오류가 난다 |
| 새 버전 결함 | 이전 로그의 첫 오류가 코드 예외다. 이미지 변경 뒤에 시작됐고, 이전 이미지에서는 같은 오류가 없었다 |
| 기존 버전의 코드 결함 | 코드 예외가 반복되지만 최근 변경이 없다. 특정 입력·작업에서만 날 수 있다 |
| 의존성 장애 | DB·SQS·S3 연결 오류로 종료한다. 같은 의존성을 쓰는 다른 workload에도 오류가 있고 지금도 이어진다 |
| 원인 해소 뒤 재시작 대기 | 종료 원인이 의존성의 일시 오류였고, 지금은 그 의존성이 정상이라고 확인된다(다른 Pod·workload가 정상 사용 중). 이 컨테이너만 `CrashLoopBackOff` 대기 중이다 |
| liveness probe 종료 | 이벤트에 liveness 실패가 있고 앱 예외는 없다. 느려진 이유를 따로 찾아야 한다 |

### 4-4. not-ready
| 원인 | 모두 확인돼야 하는 관측값 |
|---|---|
| probe 설정 오류 | 최근 probe 변경이 있고, 앱 로그는 정상이며, 새 Pod가 모두 같은 방식으로 실패한다 |
| 의존성 연결 실패 | 로그에 DB·SQS·S3 연결 오류가 있다. 보통 여러 Pod가 함께 Ready에서 빠진다 |
| 프로세스 멈춤 | 같은 Deployment의 다른 Pod는 정상인데 이 Pod만 멈췄고, 로그가 특정 시각 이후 끊겼으며, 설정·의존성 오류가 없다 |

### 4-5. rollout-stalled
| 원인 | 모두 확인돼야 하는 관측값 |
|---|---|
| 배치할 자원 부족 | 새 Pod가 Pending이고 이벤트에 FailedScheduling이 있다. NodePool 한도도 확인한다 |
| init 컨테이너 실패 | 새 Pod가 초기화 단계에 머물고, 증거(`pods`의 `initContainers`)나 현재 상태에서 init 컨테이너의 오류가 확인된다 |
| 설정 참조 오류 | CreateContainerConfigError 등 없는 Secret·ConfigMap·키를 가리키는 이벤트가 있다 |
| 준비 지연 | 새 Pod가 아직 정상적으로 진행 중이고 오류가 없다 |

## 5. 필수 조치
- 아래 표의 "Config PR"은 모두 [운영자 직접]이다. PR을 자동으로 만들거나 병합하지 않는다.
| 원인 | 권고해야 하는 조치 | 완화·해결 |
|---|---|---|
| 메모리 누수 | 개발팀에 누수 수정을 요청한다. 공통 지침 4-3의 조건을 모두 만족하면 Pod 1개 재생성을 임시 조치로 제안하고, **재발한다고 명시한다** | 임시 완화 |
| 잘못된 Limit 설정 | 사용량 근거로 Limit을 고치는 Config PR | 근본 해결 |
| 정상적인 사용 증가 | Limit 또는 요청량 조정 Config PR. 노드 여유를 함께 적는다 | 근본 해결 |
| 노드 메모리 부족 | 같은 노드의 다른 Pod와 배치를 확인하도록 운영자에게 보고 | 추가 조사 |
| 없는 태그·잘못된 이름 | 실제로 존재하고 정상 동작한 태그로 고치는 Config PR. 공유 이미지면 [운영자 직접] | 근본 해결 |
| 레지스트리 권한, 레지스트리 접근 실패 | 노드 역할, 네트워크 경로 점검을 운영자에게 보고 | 운영자 작업 |
| 설정 오류, probe 설정 오류 | 잘못된 항목을 고치는 Config PR. 비밀값·ConfigMap 원본 문제면 운영자에게 보고 | 근본 해결 |
| 새 버전 결함 | 결함이 없다고 확인된 이전 태그로 되돌리는 PR과 개발팀 수정 요청 | 임시 완화 |
| 기존 버전의 코드 결함 | 개발팀에 수정을 요청한다. 되돌릴 정상 버전이 없으면 자동 조치 없음 | 개발팀 요청 |
| 의존성 장애, 의존성 연결 실패 | DB·SQS·S3 상태와 권한 점검을 운영자에게 보고 | 운영자 작업 |
| 원인 해소 뒤 재시작 대기 | 기다리면 스스로 다시 시작한다고 먼저 적는다. 4-3의 조건을 모두 만족하고 **같은 Deployment에 Ready Pod가 0개일 때만** 그 Pod 1개 재생성. Ready Pod가 있으면 기다린다 | 임시 완화 |
| 프로세스 멈춤 | 4-3의 조건을 모두 만족하면 그 Pod 1개 재생성. 멈춘 이유는 개발팀에 조사 요청 | 임시 완화 |
| liveness probe 종료 | 느려진 원인을 추가 조사한다. probe를 늘리는 것은 원인을 확인한 뒤에만 제안한다 | 추가 조사 |
| 배치할 자원 부족, init 컨테이너 실패, 설정 참조 오류 | 막고 있는 자원·객체를 정확히 적어 보고. 이 workload의 patch로 고칠 수 있을 때만 Config PR | 원인에 따라 다름 |
| 준비 지연, 미분류 | 조치 없음. 더 필요한 증거를 적는다 | 추가 조사 |

- 누수로 `CrashLoopBackOff`인 Pod의 재생성 효과는 제한적이다. 메모리는 컨테이너 재시작으로 이미 비워졌고, 새 Pod는 재시작 대기 시간을 없애는 정도다. 이 한계를 6번 항목의 예상 영향에 적는다.
- OOM 뒤 컨테이너가 다시 시작해 Pod가 Ready이면 삭제할 수 없다. 이때 권고는 개발팀 요청과 관찰이다.

## 6. 금지 조치와 이유
| 금지 | 이유 |
|---|---|
| 메모리 누수에 Limit 상향 | 누수는 그대로이고 다음 OOM만 늦춘다 |
| 근거 없는 새 Limit 값 제안 | 설정 변경이 원인이면 직전 정상 값 복원만 검토한다. 값은 IncidentOps가 확인한다 |
| 누수·코드 결함이 들어 있는 이전 버전으로 롤백 | 같은 장애가 다시 난다. 이전 버전에 결함이 없다는 증거가 필요하다 |
| image-pull에서 Pod 삭제 | 새 Pod도 같은 이미지를 받으려다 실패한다 |
| 이어지고 있는 설정 오류·의존성 장애에서 Pod 삭제 | 새 Pod도 같은 설정과 의존성을 써서 다시 실패한다 |
| rollout-stalled에서 Pending Pod 삭제 | 같은 조건의 Pod가 다시 Pending이 된다 |
| 여러 Pod를 한꺼번에 삭제하도록 제안 | 처리할 Pod가 남지 않을 수 있고, 승인 하나는 Pod 하나에만 쓴다 |
| `kubectl rollout restart` 제안 | 허용된 조치가 아니며 Argo CD 관리 상태와 충돌할 수 있다 |

## 7. 자동 복구 가능 범위
Pod 삭제는 "조건부"여도 공통 지침 4-3의 조건을 모두 만족하고 4-5의 보류 조건이 없을 때만 승인 검토 대상이다.
| 장애 | Pod 삭제 | 분류 | 수동 조치 |
|---|---|---|---|
| `image-pull` | 금지 | 수동 | 이미지 태그 Config PR, 레지스트리·권한 점검 |
| `oom` | 조건부: 메모리 누수 | 승인 검토 | 누수 수정(개발팀), Limit 설정 Config PR |
| `crash` | 조건부: 원인 해소 뒤 재시작 대기 | 승인 검토 | 설정 Config PR, 코드 결함은 개발팀 |
| `not-ready` | 조건부: 프로세스 멈춤 | 승인 검토 | probe·환경변수 Config PR, 의존성 점검 |
| `rollout-stalled` | 금지 | 수동 | 원인별 설정 Config PR, 자원 점검 |
- `backend`와 `relay`의 이미지는 공유 이미지다. 바꾸면 영향 받는 workload를 모두 적는다.

## 8. 복구 검증 방법
- 실제 확인은 Evidence Collector가 한다. 아래 기준을 결과의 8번 항목에 적는다.
- Config PR: Argo CD가 병합 커밋을 동기화하고 롤링 업데이트가 끝난다(`updated_replicas`·`available_replicas`가 목표와 같음).
- Pod 삭제: 삭제한 UID가 사라지고 새 Pod가 Ready가 된다.
- 그다음 해당 알림이 해소된다. oom·crash 규칙은 15분 창을 보므로 해결 뒤에도 최대 15분 동안 알림이 남을 수 있다.
- 누수를 재생성으로 완화했으면 알림 해소를 근본 해결로 쓰지 않는다. 메모리 추이를 계속 관찰해야 한다고 적는다.
