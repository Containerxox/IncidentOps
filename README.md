# IncidentOps

**AWS Ops Agent를 활용한 EKS 장애 분석 및 운영자 승인 기반 복구 자동화 프로젝트입니다.**

장애가 발생하면 운영자는 여러 화면에서 로그, 메트릭, 배포 이력을 확인하며 원인을 찾아야 합니다. 이러한 과정을 줄이기 위해 장애 관련 데이터를 자동으로 수집하고, AI가 분석한 장애 원인과 복구 방안을 Slack에서 확인할 수 있도록 구성했습니다.

[Parking Guardian](https://github.com/Containerxox/Parking-guardian)의 EKS Dev 환경에서 시험 앱으로 두 가지 복구 방식을 확인했습니다.

| 장애 상황 | IncidentOps가 하는 일 | 운영자가 하는 일 |
|---|---|---|
| 프로세스가 멈춰 Pod가 요청을 받지 못함 | 장애가 계속되는 Pod를 찾아 교체 요청 | Slack에서 대상 확인 후 승인 |
| 메모리 한도를 낮춘 뒤 컨테이너가 반복 종료됨 | 이전 설정으로 되돌리는 Draft PR 생성 | GitHub에서 변경 내용 검토 후 병합 |

## 장애 대응 흐름

![IncidentOps 전체 아키텍처](assets/architecture.png)

*IncidentOps 전체 아키텍처*

<details>
<summary>상세 장애 대응 흐름 보기</summary>

```mermaid
flowchart TD
    P[Prometheus] -->|장애 감지| AM[Alertmanager]
    AM -->|Webhook| C[Evidence Collector]
    C -->|장애 증거 저장| S[(Amazon S3)]
    C -->|장애 알림| SL[Slack]
    C -->|조사 요청| A[AWS Ops Agent]
    S -->|장애 증거| A
    A -->|조사 완료| E[Amazon EventBridge]
    E --> L4["Lambda L4<br/>결과 분류"]
    L4 -->|조사 결과 보고| SL
    L4 -->|Pod 교체 요청| AP[운영자 Slack 승인]
    AP --> LS[Slack Listener]
    LS --> L5["Lambda L5<br/>Pod 삭제"]
    L5 -->|대상 재확인 후 Pod 1개 삭제| K[Amazon EKS]
    L4 -->|설정 복원 검토| L6["Lambda L6<br/>복원 PR"]
    L6 -->|Draft PR 생성| M[운영자 GitHub 병합]
    M --> G[Argo CD]
    G -->|설정 반영| K
    K -->|Pod 상태| V[Collector 복구 확인]
    AM -->|알림 해소| V
    V -->|최종 복구 보고| SL
```

</details>

1. **장애 감지와 증거 수집:** Alertmanager에서 알림을 받은 Evidence Collector가 사건 번호를 부여합니다. Pod 상태, 이벤트, 로그, 메트릭과 배포 이력을 모아 민감한 정보를 가린 뒤 S3에 저장합니다.
2. **원인 분석과 보고:** Ops Agent가 장애 당시 기록과 현재 상태를 비교합니다. 조사가 끝나면 Lambda L4가 증상, 직접 원인, 근본 원인과 권장 조치를 Slack에 전달합니다.
3. **복구 방식 선택:** L4가 조사 결과와 허용된 조치 조건을 확인합니다. Pod 교체나 설정 복원 조건에 맞지 않으면 조사 결과만 보고합니다.
4. **복구 확인:** Collector가 새 Pod의 준비 상태와 장애 알림 해소 여부를 확인합니다. 설정을 복원한 경우 복원한 값이 실제로 반영됐는지도 확인한 뒤 같은 Slack 스레드에 결과를 남깁니다.

## 장애 대응 사례

### INC-007: 메모리 설정 오류로 인한 OOMKilled

시험 앱이 시작할 때 필요한 메모리는 약 68Mi였습니다. [Config PR #15](https://github.com/Containerxox/Parking-guardian-config/pull/15)에서 메모리 한도를 128Mi에서 32Mi로 낮추자 컨테이너가 시작 직후 반복해서 종료됐습니다.

**Pod를 교체해도 새 Pod에 같은 32Mi 한도가 적용됩니다.** Ops Agent는 원인이 된 설정 변경을 찾아 이전 값으로 복원할 것을 권고했습니다.

Lambda L6는 Git 이력에서 이전 설정을 찾고, 해당 설정으로 약 65분 동안 OOM 없이 동작한 기록을 확인했습니다. 최대 메모리 사용량은 약 68Mi였습니다. 이후 [복원 PR #17](https://github.com/Containerxox/Parking-guardian-config/pull/17)을 Draft로 생성했습니다.

변경한 파일은 `apps/io-lab/deployment.yaml`이며, `resources.limits.memory` 한 줄만 수정했습니다.

```diff
-              memory: 32Mi
+              memory: 128Mi
```

| 시각 (KST) | 진행 내용 |
|---|---|
| 02:23:32 | 장애 재현을 위한 PR #15 병합 |
| 02:24:45 | 첫 OOMKilled 발생 |
| 02:26:00 | INC-007 등록과 증거 수집 |
| 02:30:32 | Slack에 원인 분석 결과 전달 |
| 02:30:45 | 복원 PR #17 생성 |
| 02:35:33 | 운영자 검토 후 병합 |
| 02:36:03 | Argo CD 동기화와 128Mi 반영 확인 |
| 02:37:58 | Pod 1/1 Ready, 알림 해소 확인 후 Slack 보고 |

2026년 12월 25일 시험에서 장애 PR 병합부터 복구 확인까지 **14분 26초**가 걸렸습니다. 운영자의 검토 시간이 포함된 1회 측정값이며, 이 중 AI 조사에는 약 4분 30초가 걸렸습니다.

### INC-006: 프로세스 정지로 인한 Pod NotReady

시험 앱의 nginx worker 프로세스를 멈춰 Pod가 요청을 받지 못하는 상황을 재현했습니다. 첫 Slack 승인 메시지가 Lambda L5에 전달되지 않아 운영자가 다시 승인했습니다.

L5는 해당 Pod에 장애가 계속되고 있는지 확인한 뒤 Kubernetes API로 승인받은 Pod 1개를 삭제했습니다. Kubernetes가 새 Pod를 생성했고 Collector가 정상 동작을 확인했습니다. 이후 같은 승인 문구를 다시 보냈을 때는 실행이 거부됐습니다.

> 두 가지 복구 방식은 EKS Dev 환경의 시험용 애플리케이션에서 테스트했으며, 실제 운영 환경 적용과 반복 테스트는 진행하지 않았습니다.

## AI 분석과 실행 권한을 분리한 이유

AI의 분석에는 잘못된 내용이 섞일 수 있다고 보고, 보고서에 적힌 명령어나 설정값은 실행하지 않도록 설계했습니다. 실제로 INC-007에서 Ops Agent는 이전 Pod가 **24시간 동안 안정적이었다**고 보고했지만, 24시간은 조회 범위였고 실제 데이터는 **약 65분**이었습니다. L6는 보고서와 별개로 메트릭의 시간과 사용량을 직접 확인합니다.

| 구성 요소 | 역할과 제한 |
|---|---|
| AWS Ops Agent | 원인과 복구 방법을 제안합니다. EKS 워크로드를 변경하는 권한은 주지 않았습니다. |
| Lambda L4 `event_handler` | 사건과 조사 결과가 일치하는지 확인하고 Slack 승인 요청, 설정 복원 검토, 보고 중 하나로 나눕니다. |
| Lambda L5 `approval_executor` | Slack 승인과 실제 Pod 상태를 다시 확인한 뒤 승인받은 Pod 1개를 삭제합니다. |
| Lambda L6 `config_pr` | Git 이력과 메트릭으로 복원할 값을 결정합니다. PR 병합 기능은 없습니다. |

### 권한 범위와 코드의 제한

IAM과 Kubernetes RBAC가 **할 수 있는 일의 범위**를 정하고, 코드가 그 안에서 **실제로 실행할 조건**을 좁힙니다.

| 구성 요소 | IAM | Kubernetes 권한 | 코드에서 추가로 제한 |
|---|---|---|---|
| Ops Agent | 증거 읽기, AWS 관리형 조사 정책 | EKS 조회용 접근 정책(namespace 3개) | 해당 없음 |
| L4 | 조사 결과 조회, 처리 기록 읽기·쓰기, L6 호출 | Pod, ReplicaSet, Deployment 조회 | 조건에 맞는 Pod가 1개일 때만 승인 요청 |
| L5 | 처리 기록과 사건 상태 읽기·쓰기 | `parking-guardian`의 Pod 조회·**삭제**, ReplicaSet·Deployment 조회 | 승인받은 Pod 1개, 허용한 workload, UID 일치 |
| L6 | 증거 읽기, PR 기록 쓰기, GitHub App 인증 정보 읽기 | 없음 | 허용한 앱의 memory limit 한 줄, Draft PR |
| Listener | L5 호출, 승인 전달 기록 쓰기 | 없음 | 승인 형식의 답글만 전달 |
| Collector | 증거와 사건 상태 읽기·쓰기, Slack·Webhook 인증 정보 읽기 | 조회만 | 저장 전 민감 정보 가림 |

- L5의 RBAC는 `parking-guardian`의 어떤 Pod든 삭제할 수 있습니다. "승인받은 1개"라는 제한은 L5 코드가 적용합니다.
- 알림 상태를 확인하기 위해 L4와 L5는 `monitoring`의 Alertmanager를 조회할 수 있습니다.
- Ops Agent의 관리형 정책에는 로그 조회 실행, 지원 케이스 생성 같은 권한이 있어 IAM 전체가 읽기 전용은 아닙니다.
- L4와 L5의 VPC 네트워크 인터페이스 권한은 리소스를 `*`로 지정합니다.

### 승인과 실행 조건

- **Pod 교체:** Slack Listener가 승인 답글을 L5에 전달합니다. 지정한 운영자의 승인은 30분 안에 한 번만 유효합니다. 삭제 직전에 Pod UID와 장애 상태를 다시 확인하고, 실행 결과가 불분명하면 삭제 요청을 반복하지 않습니다.
- **설정 복원:** 최근 메모리 한도가 낮아졌고 이전 값에서 30분 이상 정상 동작한 기록이 있어야 합니다. 복구용 GitHub App에는 Ruleset 우회 권한이 없습니다. `pr-check`는 허용된 파일에서 메모리 한도 한 줄만 이전 값으로 되돌렸는지 확인합니다.

## AWS Ops Agent와 Runbook

장애 유형에 따라 확인해야 할 로그와 메트릭이 달라 **장애 유형별 Skill 4개와 공통 Skill 2개**를 작성했습니다.

[공통 지침](agent/instructions.md)에 따라 장애 유형에 맞는 Runbook 하나를 선택하고, 장애 당시 상태와 현재 상태를 나눠 조사합니다. 확인된 사실과 추정을 구분하고 근거가 부족하면 원인을 확정하지 않도록 했습니다.

| Skill | 조사 내용 |
|---|---|
| [Kubernetes](agent/skills/kubernetes/SKILL.md) | 컨테이너 종료 사유, 재시작 기록, 이미지와 메모리 설정 변경 |
| [Node](agent/skills/node/SKILL.md) | 노드 상태, 메모리와 디스크 부족, 영향을 받은 Pod |
| [Autoscaling](agent/skills/autoscaling/SKILL.md) | 큐 적체, KEDA 확장 상태, Karpenter의 노드 생성 제한 |
| [Application](agent/skills/application/SKILL.md) | HTTP 오류와 AI 추론 단계별 처리 지연 |
| [Common](agent/skills/common/SKILL.md) | 증거 파일을 읽는 방법과 수집 오류 확인 |
| [Report-ko](agent/skills/report-ko/SKILL.md) | Slack에 전달할 한국어 보고서 형식 |

## 감사 로그와 이력 추적

사건 번호로 S3에서 장애 원인부터 운영자 승인, 실제 변경 내용과 복구 결과까지 추적할 수 있습니다.

| 기록 | 확인할 수 있는 내용 |
|---|---|
| 장애 조사 | 수집한 증거, 원인과 권장 복구 방법 |
| Pod 교체 | 승인자와 승인 시각, 예정된 API 요청과 실제 요청, 대상 UID와 응답 코드 |
| 설정 복원 | 원인 커밋, 복원 근거, PR 변경 내용, 병합자와 병합 시각 |
| 복구 확인 | Pod 준비 상태, 적용된 메모리 한도, Argo CD 동기화 상태와 최종 결과 |

예를 들어 INC-007의 S3 기록에서 Lambda Request ID를 찾아 CloudWatch Logs에서 검색하면, L6가 복원 PR #17을 생성한 실행 로그를 확인할 수 있습니다. Lambda 로그는 14일, S3의 조사 증거는 180일 동안 보관합니다.

## 한계와 향후 개선

| 확인한 한계 | 개선 방향 |
|---|---|
| 한동안 사용하지 않은 뒤 첫 Slack 승인이 전달되지 않은 사례가 있음 | 연결 상태를 점검하고 승인 전달 결과를 확인할 수 없을 때 운영자에게 안내 |
| INC-007에서 시험 앱의 Argo CD 배포 이력이 수집 대상에서 빠짐 | 장애가 난 앱을 찾아 해당 앱의 배포 이력을 수집 |
| AI가 조회 범위와 실제 데이터 기간을 혼동 | 증거에 실제 시작·종료 시각과 데이터 개수 표시 |
| 장애 PR 제목에 시험 목적이 드러나 진단에 힌트가 됨 | 원인을 드러내지 않는 커밋 제목으로 반복 시험하고 진단 결과와 복구 시간 기록 |
| Dev 시험 앱 두 개의 알림만 조사로 연결(2026-12-25 기준) | 실제 서비스의 알림을 단계적으로 연결 |
| Node, Autoscaling, Application Skill은 등록까지만 했고, 5xx·처리 지연 알림 규칙과 Prod 검증이 없음 | 알림 규칙을 추가하고 장애 유형별로 주입 시험 |
| PR 거부·닫기, 잘못된 승인 코드 처리 등은 로컬 테스트로만 확인(실환경의 거부 확인은 중복 승인뿐) | 실환경에서 실패·거부 시나리오 시험 |
| RDS, SQS, ALB 자체의 장애는 조사로 연결되지 않음 | CloudWatch 알람과 서비스별 Runbook을 추가해 장애 감지와 원인 분석 범위 확대 |
| 기존 Runbook으로 설명하기 어려운 장애가 발생할 수 있음 | 조사 기록과 실제 복구 과정을 바탕으로 Runbook을 작성하고 운영자 검토 후 추가 |

## 기술 스택

| 구분 | 기술 |
|---|---|
| 인프라 | Amazon EKS, Amazon ECR, Kubernetes, Kustomize, Docker, Terraform |
| 장애 감지와 로그 | Prometheus, Alertmanager, Blackbox Exporter, Grafana Loki, Amazon CloudWatch Logs |
| 조사와 자동화 | AWS Ops Agent, Amazon EventBridge, AWS Lambda, Go, Python |
| 배포와 협업 | Argo CD, GitHub Actions, GitHub App, GitHub Rulesets, Slack Socket Mode |
| 저장과 권한 관리 | Amazon S3, AWS Secrets Manager, External Secrets Operator, AWS IAM, EKS Pod Identity, Kubernetes RBAC |

## 저장소 구조

| 경로 | 내용 |
|---|---|
| `agent/` | 공통 지침과 Custom Skills |
| `collector/` | Go로 작성한 증거 수집기와 복구 확인 로직 |
| `lambdas/` | 조사 결과 처리, 승인 확인, Pod 삭제, 복원 PR 생성 |
| `listener/` | Slack 승인 메시지 수신 |
| `k8s/` | 장애 알림 규칙, 배포 설정, RBAC |
| `terraform/envs/dev/` | Dev 환경의 IncidentOps용 AWS 리소스 |
| `config-draft/` | Config 저장소에 반영할 설정 초안 |
| `kiro/` | 이전 설계에서 사용한 코드. 현재 실행 경로에서는 제외 |

## 로컬 테스트

저장소 루트에서 Docker를 실행한 상태로 아래 명령을 사용합니다. 패키지와 Go 모듈을 내려받기 위해 인터넷 연결이 필요합니다.

```bash
# Collector, L4, L5, Slack Listener, Agent 지침
bash scripts/verify.sh
```

L6 테스트는 별도로 실행합니다. Python 가상 환경을 활성화한 뒤 저장소 루트에서 시작합니다.

```bash
cd lambdas/config_pr
python -m pip install -r requirements.txt pytest==9.2.0
python -m pytest tests
```

## 보안

- 인증 정보는 AWS Secrets Manager에 보관합니다.
- 장애 증거를 저장하는 S3 버킷은 공개 접근을 차단하고 암호화합니다.
- 실제 인증 정보, 환경별 설정값이 담긴 tfvars, Terraform State와 plan 파일은 Git에 올리지 않습니다.
