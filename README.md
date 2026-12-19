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
- 조사와 사건의 매칭이 불확실하면 자동 복구를 하지 않는다. 자세한 기준은 [docs/SAFETY_RULES.md](docs/SAFETY_RULES.md)에 있다.

## 저장소 구조
| 경로 | 내용 | 구현 단계 |
|---|---|---|
| `docs/` | 설계, 구현 계획, 결정 기록, 진행 상황, 검증, 안전 규칙, 연동 변경 | — |
| `terraform/envs/dev/` | IncidentOps 전용 AWS 리소스 | 3~8 |
| `k8s/` | Evidence Collector, 장애 규칙(PrometheusRule), Blackbox Probe | 2, 5 |
| `collector/` | Evidence Collector 소스와 테스트 | 5 |
| `lambdas/event_handler/` | Ops Agent 이벤트 처리 Lambda | 4 |
| `lambdas/approval_executor/` | 승인 실행 Lambda | 8 |
| `kiro/` | Kiro Crew EC2 설치·설정 | 6 |
| `agent/` | Ops Agent 지침과 Skills | 3 |
| `scenarios/` | 장애 주입 절차와 결과 | 9, 10 |

## 문서
- [docs/DESIGN.md](docs/DESIGN.md): 최종 설계 v2
- [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md): 단계별 작업 목록, 완료 기준, 검증 방법
- [docs/DECISIONS.md](docs/DECISIONS.md): 기술 결정과 대안
- [docs/PROGRESS.md](docs/PROGRESS.md): 진행 상황
- [docs/VERIFICATION.md](docs/VERIFICATION.md): 미검증 항목과 검증 결과
- [docs/SAFETY_RULES.md](docs/SAFETY_RULES.md): 자동 복구 금지 조건과 실행 전 재검증
- [docs/INTEGRATION_CHANGES.md](docs/INTEGRATION_CHANGES.md): Parking Guardian 저장소 연동 변경(승인 전)

## 작업 규칙
- 다음 작업은 모두 사용자 승인 후에만 한다: AWS 리소스 생성·변경·삭제, 기존 저장소 수정, Commit, Push, 배포.
- 비밀값, 실제 tfvars, State, 계정 ID를 Git에 넣지 않는다.
- 각 단계는 검증까지 끝난 뒤에 다음 단계로 넘어간다. 검증하지 않은 결과를 성공으로 기록하지 않는다.
- 문서와 주석은 한국어로 쓰고, 식별자는 영어로 쓴다.
