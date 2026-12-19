# IncidentOps

Parking Guardian **Dev** 환경을 대상으로 한 AI 기반 장애 대응 자동화 프로젝트다.

흐름은 감지, 증거 수집, AWS Ops Agent 분석, Kiro Crew의 보고·수정 PR, Slack 승인, 복구, 정상화 검증 순서다.
Parking Guardian의 App, Infra, Config 저장소와 독립적으로 관리한다. 기존 저장소에는 연동에 필요한 최소한의 변경만, 사전 승인을 받아 반영한다.

## 범위
| 포함 | 제외 |
|---|---|
| Kubernetes 장애(Pod, Deployment, 이미지, 리소스) | AWS 인프라 장애 복구(RDS, SQS, NAT 등은 조회만 함) |
| Node 장애(감지·조사·보고만 함) | Prod 환경 |
| 자동 확장(KEDA, Karpenter) 설정 오류 | App 코드 자동 수정 |
| Application(frontend, backend, relay, worker) 장애 신호 | Infra 저장소 자동 수정 |

## 핵심 원칙
- **감지는 Prometheus와 Alertmanager 한 곳에서만 한다.**
- **분석은 Ops Agent가 읽기 전용으로 한다.** Agent Actions는 끈다.
- **Kiro Crew에는 복구 권한이 없다.** 실제 실행은 승인 실행 Lambda가 Slack 승인을 직접 다시 검증한 뒤 한 번만 한다.
- **복구는 Config 저장소 PR(Dev overlay)이 원칙이다.** 임시 복구는 Pod 삭제 한 가지만 허용한다.
- 조사와 사건의 매칭이 불확실하면 자동 복구를 하지 않는다. 승인 실행 전에는 승인자, 대상 Commit SHA와 변경 범위, 대상 Pod UID와 현재 장애 상태를 다시 검증한다.

## 저장소 구조
| 경로 | 내용 | 구현 단계 |
|---|---|---|
| `terraform/envs/dev/` | IncidentOps 전용 AWS 리소스 | 3~8 |
| `k8s/` | Evidence Collector, 장애 규칙(PrometheusRule), Blackbox Probe | 2, 5 |
| `collector/` | Evidence Collector 소스와 테스트 | 5 |
| `lambdas/event_handler/` | Ops Agent 이벤트 처리 Lambda | 4 |
| `lambdas/approval_executor/` | 승인 실행 Lambda | 8 |
| `kiro/` | Kiro Crew EC2 설치·설정 | 6 |
| `agent/` | Ops Agent 지침과 Skills | 3 |
| `scenarios/` | 장애 주입 절차와 결과 | 9, 10 |

## 문서
설계, 구현 계획, 의사결정 기록, 검증 결과, 진행 상황 문서는 로컬에서만 관리하고 이 저장소에는 올리지 않는다(`docs/`는 `.gitignore` 대상).
이 저장소에는 구현 코드, Terraform, Kubernetes Manifest, 설정, 테스트와 이 README만 둔다.

## 작업 규칙
- AWS 콘솔 설정과 외부 서비스 연동(Ops Agent, Webhook, IAM 권한 확인, EventBridge, Slack App, GitHub App)은 **사용자가 직접** 한다. Claude는 코드와 단계별 안내를 맡는다. 관리 주체가 겹치지 않도록 리소스마다 관리 주체를 하나로 정해 기록한다.
- 사용자가 직접 한 작업은 완료를 확인받은 뒤에 다음 작업으로 넘어간다.
- 다음 작업은 모두 사용자 승인 후에만 한다: AWS 리소스 생성·변경·삭제, 기존 저장소 수정, Commit, Push, 배포.
- 비밀값, 실제 tfvars, State, 계정 ID를 Git에 넣지 않는다.
- 각 단계는 검증까지 끝난 뒤에 다음 단계로 넘어간다. 검증하지 않은 결과를 성공으로 기록하지 않는다.
- 문서와 주석은 한국어로 쓰고, 식별자는 영어로 쓴다.
