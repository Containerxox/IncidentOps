# IncidentOps 최종 설계 v2

- 상태: **승인됨**(2026-12-19). 설계 단계이며 아직 구현하지 않았다.
- 대상: Parking Guardian Dev(EKS, 서울 리전 `ap-northeast-2`)
- 표기: [확인] 저장소·공식 문서로 확인, [추정] 근거 있는 추론, [미확인] 실제 시험 필요, [가정] 초기값, [계산] 계산만 하고 측정하지 않음

## 0. 승인 시 확정된 결정
| 항목 | 결정 | 기록 |
|---|---|---|
| PR 병합 방식 | A안: Slack 승인 → 필수 상태 검사 게이트(§5-2) | DECISIONS D2 |
| 복구 권한 분리 | 승인 실행 Lambda가 실행하고, Kiro Crew에는 실행 권한이 없다(§5-1) | D3 |
| App CI와 브랜치 보호 충돌 | C안: 시험 기간에 Dev 자동 태그 갱신을 제한한다. 변경 전에 따로 승인받는다(§5-3) | D4 |
| 범위 | 새 기능이나 구성 요소를 추가하지 않는다 | — |
| 안전 규칙 | 매칭 불확실 시 자동 복구 금지, 병합 전 SHA·변경 범위 재검증, Pod 삭제 전 UID·장애 상태 재검증 | [SAFETY_RULES.md](SAFETY_RULES.md) |

## 1. 목적과 범위
- Prometheus·Alertmanager가 감지한 장애마다 다음을 자동으로 처리한다.
  1. 증거를 모아 S3에 저장한다.
  2. AWS Ops Agent가 원인을 조사한다.
  3. Kiro Crew가 한국어 보고서와 Config 수정 PR 또는 임시 조치안을 Slack에 올린다.
  4. 운영자가 Slack에서 승인한 조치만 실행한다.
  5. 정상화 여부를 검증한다.
- 감지 영역은 Kubernetes, Node, Autoscaling(KEDA·Karpenter), Application(frontend·backend·relay·worker)이다.
- AWS 인프라(RDS·SQS 등)는 복구 대상이 아니다. CloudWatch 조회 대상으로만 쓴다.

## 2. 재사용 요소와 신규 요소
| 구분 | 재사용 [확인] | 신규(IncidentOps) |
|---|---|---|
| 감지 | Prometheus(scrape 15s, eval 30s), kube-state-metrics, node-exporter, KEDA·Karpenter·Argo CD 지표, `pg-alerts.yaml` 11개, Alertmanager 설정 초안(꺼짐) | 장애 규칙(PrometheusRule), Blackbox Exporter와 Probe 1개 |
| 로그 | Alloy(Pod 로그·마스킹), Alloy events, Loki(S3, dev 7일) | (연동 변경) Alloy journal 수집 |
| GitOps | Argo CD(Config `main` 자동 동기화), `check-render.py` | Config 브랜치 보호, PR 검증 워크플로 |
| 권한 패턴 | Pod Identity, ESO와 Secrets Manager | IncidentOps 역할, access entry |
| 실행 구성 요소 | — | Evidence Collector(Pod), 이벤트 처리 Lambda, 승인 실행 Lambda, Kiro Crew EC2, 증거 S3, 증거 CloudWatch 로그 그룹, EventBridge 규칙, Agent Space |
- 사전 조건:
  - Dev는 2026-12-15에 전부 삭제했다. 따라서 재구축 비용이 든다.
  - vCPU 쿼터는 16이다. Kiro EC2(2 vCPU)를 Dev 최대 부하(12~14 vCPU)와 함께 켜면 쿼터에 닿는다 [계산]. Kiro EC2는 시험할 때만 켠다.

## 3. 아키텍처와 데이터 흐름
```
[EKS Dev]
 Prometheus ─▶ Alertmanager ─┬─▶ Slack #alerts (기존 감지 알림)
 (externalLabels             └─▶ Evidence Collector (ClusterIP, Bearer)
  environment, cluster)            ① 사건 키 조회·생성 → INC 발급(S3 If-None-Match / If-Match)
 Blackbox ─Probe─▶ frontend        ② 증거 수집·마스킹 → S3 incidents/.../INC-xxx/, 요약은 CloudWatch Logs
 Alloy ─▶ Loki                     ③ Slack 장애 스레드 생성(IncidentOps 봇, ts 저장)
                                   ④ Ops Agent 웹훅(incidentId=INC, title에 INC, description에 S3 경로·요약)
                                   ⑤ 감시 루프: 웹훅 실패·조사 미시작·지연을 Slack 스레드에 보고
[AWS Ops Agent(서울), 읽기 전용, 증거 버킷 GetObject 인라인 정책]
   └─ 조사 이벤트(Created/Completed/Failed/Timed Out/Cancelled/Linked/Skipped) ─▶ EventBridge ─▶ 이벤트 처리 Lambda
        INC 매칭(§8-2) → ListJournalRecords(조사·완화 요약 md) → S3 저장 → 상태 갱신 → SSM → Kiro
        (실패·시간 초과는 Lambda가 Slack에 직접 보고)
[Kiro Crew EC2(서울), systemd, non-root, 역할 = 읽기 전용]
   ├─ 보고서(Slack 스레드), Config dev 수정 → 검증 → Kiro GitHub App으로 PR
   └─ 조치 요청(Pod 삭제 또는 PR 병합)을 승인 실행 Lambda에 전달(Invoke 권한만)
[승인 실행 Lambda(VPC, 예약 동시성 1)]
   Slack 스레드를 직접 읽어 승인 검증 → 안전 재검증(SAFETY_RULES) → S3 actions/ 조건부 생성(1회성) →
     ├─ Pod 삭제: EKS private endpoint, RBAC = pods delete(parking-guardian)
     └─ PR 병합: Approver GitHub App이 상태 검사 incidentops/approval=success(승인된 head SHA) 기록 → merge
   → Argo CD 동기화 → Kiro 복구 검증 → Slack 결과 → 사건 resolved
```

## 4. 구성 요소별 역할과 권한
| 구성 요소 | 역할 | 권한 | 금지·불가 |
|---|---|---|---|
| Alertmanager | 그룹·억제·전달 | Collector Bearer 비밀 | — |
| Evidence Collector | 사건 상태 관리, 증거 수집, 조사 시작, 조사 감시 | K8s: 대상 네임스페이스 `get/list`(secrets 제외), `pods/log`, `nodes get`. S3(§8-1). CloudWatch `PutLogEvents`(증거 로그 그룹). 웹훅 비밀과 Slack 비밀(IncidentOps 봇 `chat:write`) 읽기 | 쓰기, 판단 |
| Ops Agent | 분석, Mitigation Plan | 관리형 읽기 정책, 증거 버킷 GetObject·ListBucket 인라인, EKS access entry(네임스페이스 한정), GitHub App 읽기(App·Infra·Config), Agent Actions 끔 | 변경 |
| 이벤트 처리 Lambda | 이벤트 수신, INC 매칭, 요약 저장, Kiro 호출 | `ListJournalRecords`(IAM 액션 이름 [미확인]), S3 상태 Get/Put/List, 증거 Put, `ssm:SendCommand`(지정 문서와 Kiro 인스턴스만), Slack 봇 토큰 | 실행 |
| Kiro Crew(EC2 역할) | 보고, PR, 조치안, 검증 | EKS view access entry(네임스페이스 한정), 증거 S3 Get, CloudWatch 읽기, `lambda:InvokeFunction`(승인 실행 Lambda만). Kiro GitHub App: Config 저장소의 contents·pull_requests 쓰기만(workflows·administration 없음). Kiro용 Slack 앱(Socket Mode) | `sts:AssumeRole` 일체, kubectl 쓰기, main 직접 push, 상태 검사 설정 |
| 승인 실행 Lambda | 승인 검증, 안전 재검증, 1회 실행 | 실행 역할(신뢰 주체 = `lambda.amazonaws.com`만), EKS access entry → RBAC `pods get/list/delete`(parking-guardian), Alertmanager API 조회, S3 `actions/`·`state/` Get/Put/List, Secrets: Approver GitHub App 키와 IncidentOps 봇 토큰(`channels:history` 포함) | 허용 목록 밖 작업 |
| 사람 | Slack 승인 | Slack 승인자 ID 목록 | — |

## 5. 승인과 실행
### 5-1. IAM 수준 분리
- **Kiro는 복구 역할을 얻을 수 없다.**
  - 실행 역할의 신뢰 정책은 Lambda 서비스만 허용한다.
  - Kiro EC2 역할에는 `sts:AssumeRole` 권한이 전혀 없고, EKS 권한은 view뿐이다.
  - IAM 정책 시뮬레이터와 실제 `assume-role` 시도로 검증한다(단계 8).
- **Kiro는 승인을 위조할 수 없다.** 승인 실행 Lambda는 Kiro가 넘긴 값을 믿지 않는다. 요청에서 받는 값은 `INC`와 `action_id`뿐이다. Lambda는 Kiro와 다른 Slack 토큰으로 스레드를 직접 읽어(`conversations.replies`) 다음을 확인한다.
  1. 최신 조치안 메시지가 IncidentOps 또는 Kiro 봇의 글이고, 그 안에 `action_id`가 있다.
  2. 그 메시지 이후에 **사람 사용자**가 정확한 승인 문구 `INC-001 <workload> 승인`을 남겼다. 사람 사용자란 메시지에 `bot_id`가 없고, `user`가 승인자 목록에 있는 경우를 말한다.
  3. 승인 뒤에 조치안이 바뀌지 않았고, 승인이 유효 시간(30분 [가정]) 안이다.
- **남는 신뢰 지점**: 승인자의 Slack 계정(2단계 인증 권장), Lambda 코드와 배포 경로, IncidentOps 봇 토큰. 모두 Kiro EC2 밖에 있으므로 Kiro가 탈취돼도 실행 권한을 직접 얻지 못한다. 이 한계는 소프트웨어 기반 승인 통제의 한계로 기록한다.

### 5-2. Slack 승인으로 PR 병합(A안, 채택)
- 브랜치 보호에 필수 상태 검사 `incidentops/approval`을 둔다. 이 검사의 expected source는 **Approver GitHub App**으로 지정한다.
  - GitHub는 다른 주체가 설정한 상태로는 병합을 허용하지 않는다 [확인: GitHub 문서].
- 승인 실행 Lambda는 승인된 **head SHA에만** success를 기록한 뒤 병합 API를 호출한다.
- 승인 뒤 새 커밋이 생기면 head SHA가 바뀌어 상태가 없으므로 병합이 자동으로 막힌다. 다시 승인해야 한다.
- 브랜치 보호를 우회하지 않는다. 사람 리뷰 대신 "지정 App의 승인 상태"가 병합 요건이 된다. PR 상태 설명에 Slack 승인자 ID와 메시지 링크를 남긴다.
- 필수 검사로 `check-render`(PR 검증 워크플로)도 함께 둔다.
- Kiro GitHub App에는 `workflows` 권한을 주지 않는다. 그래서 Kiro는 워크플로 파일을 고칠 수 없다 [확인 필요]. 또 expected source 때문에 Kiro가 승인 상태를 대신 기록할 수 없다.
- 대안인 B안(GitHub에서 사람이 직접 승인)은 A안 구현이 막힐 때의 예비안으로 남긴다. B안으로 바꿔도 Lambda와 브랜치 보호의 나머지 구성은 그대로 쓴다.

### 5-3. App CI와 브랜치 보호의 충돌(C안, 변경 전에 승인)
- `capston/.github/workflows/build-push.yml`의 `update-config` 작업이 develop 빌드마다 Config `main`에 Dev `newTag`를 직접 push한다 [확인]. 브랜치 보호를 켜면 이 push가 거부된다.
- 개인 계정 저장소는 우회 목록(bypass)에 주체를 추가할 수 없다 [확인: GitHub 문서].
- 채택한 방향은 C안이다. 시험 기간에만 Dev 자동 태그 갱신을 제한한다. 영향 분석과 적용 방법은 [INTEGRATION_CHANGES.md](INTEGRATION_CHANGES.md)에 적었다. 적용 전에 따로 승인받는다.

### 5-4. 중복 승인과 재실행 방지
- `action_id`는 해시(INC, 조치 종류, 대상, 대상 식별자)다.
  - Pod 삭제의 대상 식별자는 Pod 이름과 UID다.
  - PR 병합의 대상 식별자는 PR 번호, head SHA, diff 해시다.
- 실행 전에 `actions/<INC>/<action_id>.json`을 `If-None-Match: *` 조건으로 생성한다.
  - 객체가 이미 있으면 412가 반환된다. 이때는 재실행하지 않고 이전 결과를 보고한다 [확인: S3 조건부 쓰기].
  - 승인 메시지 `ts`도 기록해서 같은 승인을 다른 조치에 쓰지 못하게 한다. 승인은 한 번만 소비된다.
- 승인 실행 Lambda의 예약 동시성을 1로 둬서 동시 요청 경합을 없앤다.
- 실행 결과는 같은 객체에 `If-Match` 조건으로 갱신한다.

## 6. 사건 키와 중복 방지
- **사건 키** = `environment/cluster/namespace/workload/fault_class`
  - `environment`와 `cluster`는 Prometheus `externalLabels`에서 온다. 현재는 이 설정이 없으므로 연동 변경이 필요하다 [확인].
  - `workload`는 규칙에서 Pod 이름으로 Deployment 이름을 추출한다. 노드 장애는 노드 이름을, Probe는 `frontend`를 쓴다.
- 키에 `fault_class`가 들어 있으므로, 같은 워크로드의 서로 다른 장애를 하나로 묶지 않는다.
- 한 장애가 여러 유형으로 쪼개지지 않도록 규칙 단계에서 원인 우선순위를 적용한다. 순서는 image-pull > oom > crash > not-ready > rollout-stalled이다.
  - `crash` 규칙: `last_terminated_reason="OOMKilled"`인 컨테이너는 `unless`로 제외한다.
  - `not-ready` 규칙: waiting reason이 있거나 최근 OOM이 있는 Pod는 제외한다.
  - `rollout-stalled` 규칙: 같은 워크로드에 image-pull, crash, oom 알림이 켜져 있으면 제외한다.
  - Alertmanager inhibit는 보조 수단으로 쓴다.
- 같은 키의 알림이 반복되면 같은 INC로 `updated`만 보낸다. 사건이 닫힌 뒤 쿨다운(30분 [가정])이 지나면 새 INC를 만든다.
- 같은 워크로드에 키가 다른 사건이 함께 열리면 둘 다 유지하고, 보고서에 서로를 "관련 사건"으로 표시한다.
- 서비스 신호(5xx, p95)는 `fault_class=signal`이다. PR을 만들지 않고 원인 조사만 한다.

## 7. Frontend Blackbox Exporter(최소 구성)
- 필요한 이유: Frontend(nginx)는 메트릭이 없다. 또 nginx의 `/healthz`는 고정 응답이라 정적 파일 서빙이 실제로 되는지 보장하지 못한다 [확인: `nginx.conf`].
- 구성:
  - Blackbox Exporter 1개를 둔다(`prometheus-community/prometheus-blackbox-exporter` 차트 [확인], `http_2xx` 모듈).
  - Prometheus Operator `Probe` 1개로 `http://frontend.parking-guardian.svc:8080/`를 30초마다 검사한다.
- 규칙: `probe_success == 0`이 2분 지속되면 알림을 낸다. 라벨은 `workload=frontend`, `fault_class=http-probe`이다.
- 클러스터 내부 경로만 검사한다. ALB, DNS, 인증서는 범위 밖이다.

## 8. Collector 상태 관리, 매칭, 실패 보고
### 8-1. S3 구조와 권한
```
state/counter.json                                       # INC 번호. If-Match(ETag)로 증가, 412이면 다시 시도
state/open/<env>/<cluster>/<ns>/<workload>/<class>.json  # 열린 사건 표지(INC, status, last_seen, task_id, match_method, slack_ts)
incidents/<yyyy>/<mm>/INC-xxx/                           # 증거, agent/, manifest.json
actions/<INC>/<action_id>.json                           # 승인 실행 기록(1회성)
unmatched/<task_id>.json                                 # 매칭되지 않은 조사
```
- Collector 권한(증거 버킷 한정):
  - `s3:GetObject`: `If-Match` 갱신에도 필요하다 [확인].
  - `s3:PutObject`: 조건부 생성과 갱신에 쓴다.
  - `s3:ListBucket`: prefix 조건을 둔다. 이 권한이 없으면 없는 키를 읽을 때 404가 아니라 403이 반환된다 [확인: GetObject API 문서].
  - `s3:DeleteObject`는 주지 않는다. 사건을 닫을 때는 `status=closed`로 갱신한다.
- Ops Agent 역할은 `incidents/` 읽기만 갖는다.
- 버킷 설정: 공개 차단, TLS 전용, SSE-S3, 버전 관리 사용, Lifecycle 30일 [가정].

### 8-2. EventBridge 이벤트와 INC 매칭
- 이벤트에는 `task_id`, `status`, `summary_record_id`만 있고 INC는 없다 [확인].
- 매칭 방법:
  1. **본문 매칭**(`match_method=body`): `ListJournalRecords`로 받은 기록에서 `INC-\d+`를 찾는다 [추정].
  2. **웹훅 응답 ID**(`match_method=webhook_id`): 웹훅 응답에 조사 ID가 담긴다면 이 방법을 쓴다 [미확인].
  3. **시간 상관 매칭**(`match_method=time`): ±3분 [가정] 안에 후보가 정확히 1개일 때만 연결한다. **보고 전용이며 자동 복구는 금지한다.**
  4. 위 방법이 모두 실패하면 `unmatched/`에 기록하고 Slack에 알린다. 연결은 사람이 한다.
- 자동 복구는 `match_method`가 `body` 또는 `webhook_id`일 때만 허용한다([SAFETY_RULES.md](SAFETY_RULES.md) R1).

### 8-3. 조사 실패·시간 초과 보고
| 상황 | 감지 주체 | Slack 보고(사건 스레드) |
|---|---|---|
| 웹훅 호출 실패 | Collector(3회 재시도 후) | "조사 시작 실패: HTTP 코드" |
| 웹훅 성공 후 10분 [가정] 동안 `task_id` 없음 | Collector 감시 루프(1분 주기) | "조사 시작 확인 안 됨" |
| `Failed`·`Timed Out`·`Cancelled` | 이벤트 처리 Lambda | 상태, 기록 링크, "수동 조사 필요" |
| `Linked`·`Skipped` | 이벤트 처리 Lambda | 연결된 조사 또는 건너뛴 사유 |
| SSM 실패, 또는 `Completed` 후 60분 [가정] 동안 Kiro 보고 없음 | 이벤트 처리 Lambda | "Kiro 전달 실패", 요약의 S3 위치 |
- Slack 스레드는 Collector가 만든다. 그래서 Kiro EC2가 꺼져 있어도 실패 보고는 Slack에 남는다.

## 9. 저장소와 연동
- IncidentOps 저장소 구조는 [README.md](../README.md)에 있다.
- Parking Guardian 저장소 변경 목록은 [INTEGRATION_CHANGES.md](INTEGRATION_CHANGES.md)에 있다. 모두 사전 승인을 받은 뒤 사람이 PR로 반영한다.
- IncidentOps Terraform은 Parking Guardian 값을 `terraform_remote_state`로 읽기만 한다. State는 별도 key(`incidentops/dev/...`)에 둔다.
- Lambda가 클러스터 SG에 접근하기 위한 규칙 1개는 교차 소유다. 삭제할 때는 IncidentOps를 먼저 지운다.

## 10. 장애 유형별 처리
| 영역 | fault_class | 감지 | 추가 증거 | 복구 |
|---|---|---|---|---|
| Kubernetes | image-pull | waiting reason ImagePullBackOff·ErrImagePull | Pod 이벤트, 이미지 태그, Config 이력 | Config PR(태그) |
| Kubernetes | oom | last_terminated_reason OOMKilled | 메모리 추이, limit, 로그 | Config PR(limit). 누수가 의심되면 Pod 삭제와 개발팀 보고 |
| Kubernetes | crash | CrashLoopBackOff(OOM 제외) | current·previous 로그 | 설정 오류는 Config PR. 코드 결함은 Pod 삭제와 개발팀 보고 |
| Kubernetes | not-ready | Ready=false 지속 | probe 설정, 의존성 상태 | Config PR(probe·env) |
| Kubernetes | rollout-stalled | 업데이트 정체 | ReplicaSet, 이벤트 | 원인에 따라 다름 |
| Node | node-* | NotReady, Pressure | 노드 조건, journal | 조사·보고만 |
| Autoscaling | keda-*, karpenter-* | 큐 적체와 max 도달, ScaledObject 오류, NodePool 한도 | ScaledObject, NodePool, 이벤트 | Config PR(dev overlay) |
| Application | signal | 5xx, p95, 큐 지연 | 로그, 메트릭 | 조사·보고만 |
| Application | http-probe | Blackbox 실패 | nginx 로그, 설정 | 원인에 따라 다름 |
- 임시 복구는 Pod 삭제 한 가지만 허용한다. `rollout restart`는 Argo `selfHeal`과 충돌할 수 있다 [추정]. 그래서 시험 전에는 허용하지 않는다.
- OOM은 메모리 누수와 limit 오설정을 구분한다. 증거가 부족하면 "미분류"로 보고하고 분류를 강제하지 않는다.

## 11. 구현 순서
- 단계 0~10으로 나눈다. 세부 내용은 [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md)에 있다.

## 12. 지원되지 않거나 검증이 필요한 기능
- 목록과 검증 계획은 [VERIFICATION.md](VERIFICATION.md)에 있다.
