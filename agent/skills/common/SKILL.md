---
name: incidentops-common
description: Reference for reading IncidentOps evidence bundles in S3 (manifest.json and evidence/*.json) for Parking Guardian. Use in every IncidentOps incident investigation to understand what each evidence file and field contains, its time window, truncation and collection errors, and how to compare evidence at failure time with the current EKS state. This is a reference only; it does not contain root-cause criteria or recovery actions for any fault class.
---

# IncidentOps 증거 읽기 참고 자료

증거 파일의 뜻과 한계만 설명한다. 원인 판단과 조치는 장애별 Skill에, 반드시 지킬 규칙은 공통 지침에 있다.

## 1. 저장 구조
- `manifest.json`: `incident_id`, `key`, `collected_at`, `files`, `errors`, `highlights`
- `evidence/<이름>.json`: 아래 2절의 파일
- `highlights`는 자동 요약이다. 방향을 잡는 데만 쓰고, 근거로 쓸 때는 원본 증거 파일을 확인한다.
- 모든 값은 저장 전에 마스킹됐다. 가려진 값은 원래 값을 추측하지 않는다.

## 2. 증거 파일 사전
| 파일 | 내용 | 한계 |
|---|---|---|
| `alert` | 알림 이름, 심각도, 라벨, `opened_at`, 사건 키 | 알림은 Pod가 아니라 workload 단위다. `opened_at`은 사건 생성 시각이며 알림 발생 시각이 아니다 |
| `notes` | 이번 수집 범위에 대한 설명 | 있을 때만 저장된다 |
| `deployment` | generation, 상태 수, 조건, 전략, 이미지, 요청·한도, probe 시간값 | 환경변수·command·볼륨은 일부러 넣지 않았다. exec probe의 명령도 없다 |
| `pods` | Pod 이름·UID·노드, 조건, 컨테이너의 `state`·`lastState`·재시작 수·이미지·자원 | 문제가 큰 순서로 최대 5개다. `initContainers`는 init 컨테이너가 있을 때만 있다. **소유자 정보는 없다** |
| `events` | Deployment와 Pod(노드 사건이면 노드)의 이벤트 | 최근 50개다. Kubernetes 이벤트는 시간이 지나면 사라진다 |
| `logs` | 준비되지 않았거나 재시작한 컨테이너의 로그. `(previous)`는 이전 컨테이너 | Pod 3개, 컨테이너마다 뒤 200줄이다. 이름 끝이 `(init)`이면 실패했거나 실행 중인 init 컨테이너의 뒤 50줄(8KiB)이다. 크기가 넘치면 `(init)`부터 줄이거나 뺀다(`errors`에 남는다) |
| `loki_app` | 앱 로그. `priority`는 error·warn, `context`는 info·unknown | 수집 전 15분, 각각 최대 100줄이다 |
| `metrics` | 수집 시점의 Prometheus 값(`expr`, `result`) | 한 시점의 값이다. 이름에 5m·15m가 있으면 그 기간의 집계다 |
| `metrics_range` | 메모리 사용량과 Limit, 처리량의 추이. `throughput`은 처리량의 지표 이름과 조회 상태 | oom에만 있다. 수집 전 30분, 30초 간격이라 순간 최대값은 놓칠 수 있다. 처리량은 workload 합계의 5분 평균이다 |
| `changes` | Argo CD 앱의 sync·revision·health·최근 배포 5개와 커밋 주소 | **무엇이 바뀌었는지는 없다.** 커밋 내용은 연결된 Config 저장소에서 읽는다 |
| `node` | 노드 조건, taint, 용량, 허용된 라벨 | — |
| `pods_on_node` | 그 노드의 `parking-guardian` Pod | 다른 네임스페이스의 Pod는 없다 |
| `scaledobject` | KEDA 최소·최대 개수, 주기, trigger 종류, 조건 | trigger의 상세 설정(큐 주소, 기준값)은 없다 |
| `nodepools` | 모든 NodePool의 한도, 사용량, 조건 | — |
| `pending_pods` | `parking-guardian`의 Pending Pod | 최대 5개다 |
| `loki_keda`, `loki_karpenter` | 컨트롤러 로그 | `loki_app`과 같은 창과 줄 수다 |
| `loki_node_journal` | kubelet·containerd·커널 로그 | 현재는 수집하지 않는다. 없으면 `notes`를 확인한다 |

- `throughput`의 `status`: `ok`(0이 아닌 값이 있음), `zero`(실제로 0), `no_data`(조회했지만 값이 없음), `query_failed`(조회 실패), `no_metric`(frontend처럼 지표가 없음). **`zero`만 처리량이 0이라는 뜻이다.** 나머지는 "확인 못 함"으로 쓴다.
- 대상 Deployment가 둘 이상이면 이름 뒤에 Deployment 이름이 붙는다: `deployment.relay`, `pods.relay`, `events.relay`, `loki_app.relay`.

## 3. 부분 실패 해석
| `errors`의 모양 | 뜻 | 다루는 방법 |
|---|---|---|
| `<소스>: timeout` 또는 오류 문구 | 그 항목을 수집하지 못했다 | "확인 못 함"으로 쓴다. 현재 상태로 보충하면 "현재 값"이라고 밝힌다 |
| `크기 제한으로 일부 잘림` | 긴 문자열의 앞부분이 없다 | 처음 오류를 놓쳤을 수 있다고 쓴다 |
| `사건 전체 크기 제한으로 제외` | 파일이 저장되지 않았다 | 없는 증거로 다룬다 |
- 지표의 `result`가 비어 있으면 0이 아니라 "결과 없음"이다. 대상이 없거나, 수집되지 않았거나, 요청이 없었던 경우를 구분하지 못한다.

## 4. 장애 당시와 현재 비교
| 비교할 것 | 장애 당시 | 현재 |
|---|---|---|
| 기준 시각 | `manifest.json`의 `collected_at` | 직접 조회한 시각 |
| Pod | `pods`의 이름과 UID | 같은 UID가 있는가. 이름이 달라졌으면 교체된 것이다 |
| 배포 | `changes`의 revision, `deployment`의 generation·이미지 | 그 뒤 새 배포가 있었는가 |
| 증상 | `state`, 조건, 지표 | 같은 사유가 남아 있는가 |
- 배포와 장애의 관계는 시각 순서로 확인한다: 배포 시각 → 첫 오류 시각 → 알림 시각. 배포가 먼저라는 사실만으로 원인으로 확정하지 않는다.
- 알림 시각은 장애 시작보다 늦다. 규칙에 지속 시간이 있기 때문이다.
- 현재 상태를 조회할 수 없으면 "현재 상태 확인 못 함"으로 쓴다.

## 5. 같은 시간대의 다른 사건
- 같은 원인이 여러 알림을 만들 수 있다. 예: NodePool 한도와 Pod 배치 실패.
- 관련이 의심되면 대상과 시각만 적고 사건 번호는 쓰지 않는다. 원인은 이번 사건의 증거로만 판단한다.
