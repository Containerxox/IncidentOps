---
name: incidentops-node
description: Runbook for Kubernetes node faults in the Parking Guardian EKS cluster. Use only when the IncidentOps fault_class is node-not-ready or node-pressure (NotReady or Unknown node, MemoryPressure, DiskPressure, PIDPressure, kernel OOM on a node). Investigation and reporting only; no automatic recovery is available. Do not use for Pod OOMKilled, CrashLoopBackOff, KEDA, NodePool limit, HTTP, or latency incidents.
---

# 노드 장애 런북

## 1. 적용 대상
- `fault_class`: `node-not-ready`, `node-pressure`
- `workload`는 노드 이름이고 `namespace`는 `cluster`다.
- 이 런북은 **조사와 보고만** 한다. 자동 복구는 없다.

## 2. 필요한 증거
| 장애 | 증거 파일 | 지표 |
|---|---|---|
| `node-not-ready` | `node`, `events`, `pods_on_node`, `notes`, `changes` | `node_conditions`, `pods_on_node_not_ready`, `node_memory_available_bytes`, `node_root_fs_avail_bytes` |
| `node-pressure` | `node`, `events`, `pods_on_node`, `notes` | `node_conditions`, `node_memory_available_bytes`, `node_memory_total_bytes`, `node_root_fs_avail_bytes`, `node_root_fs_size_bytes`, `node_oom_kills_30m` |

**한계**
- kubelet·containerd·커널 로그는 현재 수집하지 않는다(`notes` 참고). 이 로그가 있어야 확정되는 원인은 "추정"으로만 쓴다.
- `pods_on_node`에는 `parking-guardian` Pod만 있다. 다른 네임스페이스의 사용량은 "확인 못 함"이다.

## 3. 조사 순서
1. `node`의 조건에서 Ready 값이 `False`인지 `Unknown`인지, 압박 조건이 무엇인지, 언제 바뀌었는지 읽는다.
2. 노드 라벨로 관리 주체를 구분한다: `karpenter.sh/nodepool`이 있으면 Karpenter 노드, `eks.amazonaws.com/nodegroup`이 있으면 Managed Node Group이다.
3. `events`에서 노드 상태 변경, 축출, 종료 준비(drain·disruption) 기록을 시각 순서로 본다.
4. 메모리·디스크 지표와 `node_oom_kills_30m`을 읽는다.
5. `pods_on_node`로 영향받은 workload를 적는다.
6. 현재 노드가 있는지, 새 노드로 교체됐는지 확인한다.

## 4. 원인별 판단 기준
### 4-1. node-not-ready
| 원인 | 모두 확인돼야 하는 관측값 |
|---|---|
| 계획된 종료·교체 | 이벤트에 Karpenter의 중단·만료·통합 또는 노드 그룹 업데이트가 있고, 그 뒤에 NotReady가 됐다 |
| 노드와 제어 영역의 연결 끊김 | Ready가 `Unknown`이고 마지막 보고 뒤로 갱신이 없다. EC2 인스턴스가 실행 중인지는 따로 확인해야 한다 |
| 인스턴스 장애·종료 | EC2 상태 확인 실패나 종료가 AWS 조회로 확인된다 |
| 자원 고갈로 kubelet 이상 | Ready가 `False`이고, 직전 메모리·디스크 여유가 거의 없었다 |
| 미분류 | 위 관측값을 확인하지 못했다. kubelet 로그가 필요하다 |

### 4-2. node-pressure
| 원인 | 모두 확인돼야 하는 관측값 |
|---|---|
| 특정 Pod의 메모리 사용 | MemoryPressure가 있고, 사용량이 큰 Pod가 확인된다 |
| 노드 전체의 메모리 부족 | 사용 가능한 메모리가 거의 없지만 한 Pod에 몰리지 않는다. 노드에 놓인 요청·한도 합계를 확인한다 |
| 디스크 사용 증가 | DiskPressure가 있고 루트 디스크 여유가 작다. 이미지·로그·emptyDir 중 무엇인지는 현재 증거로 확정하지 못한다 |
| 프로세스 수 고갈 | PIDPressure가 있다. 원인 Pod는 추가 확인이 필요하다 |
- 커널 OOM 횟수가 늘었다는 것은 노드에서 프로세스가 강제 종료됐다는 뜻이다. 컨테이너 Limit 때문인지 노드 메모리 부족 때문인지는 이 값만으로 구분하지 못한다.

## 5. 필수 조치
- 모든 조치는 **[운영자 직접]** 이다. 6번 항목에 우선순위와 이유를 적는다.
- 계획된 교체면 새 노드와 Pod가 정상인지 확인하도록 안내한다. 추가 조치는 없다.
- 인스턴스 장애·연결 끊김이면 인스턴스 상태, 네트워크, 노드 역할을 점검하도록 보고한다. 관리 주체(Karpenter 또는 노드 그룹)에 맞는 교체 절차가 필요하다고 적는다.
- 특정 Pod가 원인이면 그 workload와 사용량을 적고, 해당 workload의 자원 설정 검토를 요청한다. 애플리케이션 누수가 의심되면 개발팀 에스컬레이션이 필요하다고 적는다.
- 디스크·PID 문제면 노드 안에서 확인할 항목을 적는다.
- 미분류이면 필요한 로그(kubelet, containerd, 커널)와 시간대를 적는다.

## 6. 금지 조치와 이유
| 금지 | 이유 |
|---|---|
| 노드 위 Pod 삭제를 복구 방안으로 제안 | 노드 문제는 남고, 이 사건에서는 승인 실행 Lambda도 거부한다 |
| 노드 삭제·종료·drain을 자동 조치로 제안 | 허용된 자동 복구 범위가 아니다. 다른 Pod도 함께 중단된다 |
| NodePool 변경을 이 사건의 자동 조치로 제안 | 노드 이름과 NodePool 변경의 관계를 자동으로 확정할 수 없어 승인 실행 Lambda가 거부한다 |
| 로그 없이 kubelet·커널 원인을 확정 | 현재 journal을 수집하지 않아 근거가 없다 |

## 7. 자동 복구 가능 범위
노드 장애에는 자동 복구가 없다. 조사와 보고만 한다.
| 장애 | Pod 삭제 | 분류 | 수동 조치 |
|---|---|---|---|
| `node-not-ready` | 금지 | 분석만 | 인스턴스·네트워크 점검, 노드 교체(운영자) |
| `node-pressure` | 금지 | 분석만 | 사용량·디스크 점검(운영자) |
## 8. 복구 검증 방법
- 노드가 Ready로 돌아오거나 새 노드로 교체되고, 압박 조건이 사라진다.
- 영향받은 workload의 Ready Pod 수가 목표와 같다.
- 운영자가 직접 조치한 경우 승인 실행 기록이 없으므로 Collector의 자동 복구 확인은 시작되지 않는다. 알림 해소와 위 값을 운영자가 확인하도록 적는다.
