# terraform/envs/dev

IncidentOps 전용 AWS 리소스를 둔다. **아직 코드가 없다.** 생성은 단계별로 사전 승인을 받는다.

| 리소스 | 단계 | 비고 |
|---|---|---|
| 증거 S3 버킷(공개 차단, TLS 전용, SSE-S3, 버전 관리, Lifecycle 30일) | 3 | 이름에 계정 ID를 쓰더라도 문서에는 기록하지 않는다 |
| Ops Agent 역할의 S3 인라인 정책(`incidents/` 읽기) | 3 | Agent Space 생성은 콘솔·CLI 절차로 한다(Terraform 지원 여부 [미확인]) |
| CloudWatch 로그 그룹(증거 요약) | 5 | 보존 기간 짧게 설정 |
| Collector 역할과 Pod Identity 연결, ECR 저장소 | 5 | |
| EventBridge 규칙(`aws.aidevops`)과 이벤트 처리 Lambda | 4 | |
| Kiro Crew EC2, 인스턴스 역할(읽기 전용, 승인 실행 Lambda Invoke만), SSM 문서 | 6 | 시험할 때만 켠다(vCPU 쿼터 16) |
| 승인 실행 Lambda(VPC, 예약 동시성 1)와 실행 역할(신뢰 주체 Lambda만) | 8 | |
| EKS access entry(Agent, Kiro view, 승인 실행 Lambda) | 3·6·8 | |
| Lambda에서 클러스터 SG로 가는 규칙 | 8 | 교차 소유. IncidentOps를 먼저 삭제한다 |

- State: 기존 tfstate 버킷의 별도 key `incidentops/dev/...`. `backend.hcl`은 Git에 넣지 않는다.
- Parking Guardian 값(VPC, 클러스터 이름 등)은 `terraform_remote_state`로 읽기만 한다.
