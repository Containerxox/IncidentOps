# IncidentOps 구현 계획

## 진행 규칙
- 각 단계는 **작업 → 검증 → PROGRESS.md 기록 → 사용자 확인**을 거친 뒤 다음 단계로 넘어간다.
- 다음 작업은 각각 그때마다 사전 승인을 받는다. 승인 지점은 단계마다 표시했다.
  - AWS 리소스 생성·변경·삭제
  - Parking Guardian 저장소 변경
  - Commit, Push
  - 배포(kubectl, Argo CD sync, Helm)
- 미검증 기능은 해당 단계에서 실제로 검증한다. 실패하면 [VERIFICATION.md](VERIFICATION.md)에 기록하고, 설계를 수정할지 사용자와 결정한다.
- 비용이 드는 단계에서는 시작 전에 예상 비용을 계산하고 [계산]으로 표시한다. 단계가 끝나면 끄거나 삭제하는 절차도 함께 적는다.

## 단계 0. 사전 결정
- 작업:
  - C안 적용 방법을 확정한다([INTEGRATION_CHANGES.md](INTEGRATION_CHANGES.md) §C안).
  - Dev 재구축 비용과 사용 시간 계획을 세운다.
  - Kiro 요금제(Free 또는 Pro)를 정한다.
  - Ops Agent 무료 체험 기간을 확인한다.
  - 신규 AWS 리소스 목록을 확정한다.
- 완료 기준: 사용자가 각 항목을 결정한다.
- 검증 방법: DECISIONS.md에 결정을 기록한다.
- 영향 저장소: 없음

## 단계 1. 저장소 뼈대와 감지 경로
- 작업:
  - 1-1. IncidentOps 디렉터리 구조와 문서를 만든다(**완료, 미커밋**).
  - 1-2. Dev를 재구축한다(Parking Guardian 절차를 따른다). **[승인: AWS 비용]**
  - 1-3. Config 연동 PR을 낸다: Alertmanager 활성화, Slack 수신자, `externalLabels`. **[승인: Config 변경]**
- 완료 기준: 통제 시험 규칙으로 Slack에 Firing과 Resolved가 각각 1회 도착한다.
- 검증 방법:
  - `amtool check-config`를 실행한다.
  - Prometheus `/api/v1/status/config`에서 `external_labels`를 확인한다.
  - Slack 수신을 화면으로 확인한다.
- 영향 저장소: Config, Infra(재구축만 하고 코드는 바꾸지 않음)

## 단계 2. 장애 규칙과 Blackbox
- 작업:
  - IncidentOps `k8s/`에 PrometheusRule을 둔다(사건 키 라벨, 원인 우선순위 `unless`).
  - Blackbox Exporter와 Probe 1개를 둔다.
  - Config에 Argo Application `incidentops`를 추가한다. **[승인: Config 변경·배포]**
  - 기존 `pg-alerts.yaml`에 라벨을 추가하는 PR을 낸다. **[승인]**
- 완료 기준:
  - promtool 단위 테스트를 통과한다.
  - 정상 상태로 30분 동안 알림이 0건이다.
  - 장애 유형별 통제 주입에서 기대한 `fault_class` 하나만 발생한다.
- 검증 방법:
  - `promtool test rules`를 실행한다.
  - `/metrics`에서 실제 지표 이름을 확인한다.
  - 콜드 스타트와 정상 롤아웃에서 오탐이 없는지 측정한다.
  - Probe의 정적 대상 필드명을 확인한다.
- 영향 저장소: IncidentOps, Config

## 단계 3. Ops Agent 연결
- 작업:
  - Agent Space를 만든다. **[승인: AWS]**
  - 읽기 권한, 증거 버킷과 S3 인라인 정책, EKS access entry를 구성한다.
  - GitHub 읽기 연결, 지침, Skills 5개를 올린다.
  - Alertmanager `payload` 템플릿으로 웹훅을 직접 호출한다(Collector 없이).
- 완료 기준:
  - 웹훅 1회로 조사가 생성된다.
  - S3의 시험 증거 파일 내용을 Agent가 요약에 인용한다.
- 검증 방법:
  - 조사 기록을 확인한다.
  - CloudTrail에서 Agent 역할의 `GetObject`를 확인한다.
  - 웹훅 응답 본문에 조사 ID가 있는지 확인한다.
  - 기록 본문에 INC가 남는지 확인한다.
- 영향 저장소: IncidentOps(terraform, agent), Config(Alertmanager 수신자)

## 단계 4. 이벤트 처리 Lambda
- 작업:
  - EventBridge 규칙(`aws.aidevops`)과 Lambda를 만든다. **[승인: AWS]**
  - 매칭(`body`/`webhook_id`/`time`)을 구현한다.
  - `ListJournalRecords`로 요약을 S3에 저장한다.
  - 실패 이벤트를 Slack에 보고한다.
- 완료 기준:
  - 매칭 성공, 미매칭, `Failed`(또는 `Cancelled`) 사례가 각각 의도대로 처리된다.
  - `time` 매칭이 자동 복구 대상에서 제외된다.
- 검증 방법:
  - 실제 이벤트 페이로드를 저장해 단위 테스트를 만든다.
  - 실제 조사 2건 이상으로 확인한다.
- 영향 저장소: IncidentOps

## 단계 5. Evidence Collector
- 작업:
  - 상태 관리(S3 조건부 쓰기), 증거 수집과 마스킹, CloudWatch 요약, Slack 스레드, 웹훅, 감시 루프를 구현한다.
  - 배포한다. **[승인: AWS·배포]**
- 완료 기준:
  - 같은 장애를 2회 주입하면 INC가 1개 생긴다.
  - 서로 다른 장애 2개를 동시에 주입하면 INC가 2개 생긴다.
  - 증거에 비밀값이 0건이다.
  - 웹훅 실패 시 Slack에 보고된다.
- 검증 방법:
  - 단위 테스트를 실행한다(동시 생성 경합, 412 재시도, 403과 404 구분).
  - 마스킹 grep을 실행한다.
  - 장애를 주입해 시험한다.
- 영향 저장소: IncidentOps

## 단계 6. Kiro Crew
- 작업:
  - EC2(non-root, systemd)를 만든다. **[승인: AWS 비용]**
  - Slack Socket Mode, SSM 문서, 권한 YAML(deny 규칙), 읽기 전용 역할을 구성한다.
- 완료 기준:
  - 조사가 끝나면 한국어 보고서 1건이 사건 스레드에 올라온다.
  - Kiro 역할로 kubectl 쓰기와 `assume-role`을 시도하면 거부된다.
- 검증 방법:
  - SSM 실행 기록을 확인한다.
  - 거부 시도의 CloudTrail 기록을 확인한다.
  - credits 소모량을 기록한다.
- 영향 저장소: IncidentOps

## 단계 7. Config 브랜치 보호와 Kiro PR
- 작업:
  - C안을 적용한다. **[승인: App 또는 GitHub 설정 변경]**
  - Config `check-render` 워크플로를 추가한다. **[승인: Config 변경]**
  - 브랜치 보호를 설정한다. 필수 검사는 `check-render`와 `incidentops/approval`(expected source = Approver App)이다. **[승인]**
  - Kiro GitHub App을 설치한다(Config만, workflows 권한 없음).
- 완료 기준:
  - Kiro가 PR을 만들 수 있다.
  - Kiro는 main에 직접 push하지 못한다.
  - Kiro는 병합하지 못한다.
  - Kiro는 승인 상태를 기록하지 못한다.
  - Kiro는 워크플로 파일을 수정하지 못한다.
- 검증 방법: 각 거부 시도의 API 응답을 기록한다.
- 영향 저장소: Config, App(C안에 따라)

## 단계 8. 승인 실행 Lambda
- 작업:
  - Lambda를 만든다(VPC, 예약 동시성 1). **[승인: AWS]**
  - Approver App, RBAC(`pods get/list/delete`), [SAFETY_RULES.md](SAFETY_RULES.md) R1~R5를 구현한다.
- 완료 기준: 다음 거부 시험이 전부 실행되지 않음으로 끝나고, 정상 승인 1건만 1회 실행된다.
  - 승인 없음
  - 승인자가 아님
  - 봇이 쓴 승인
  - 문구 불일치
  - 유효 시간 초과
  - 승인 후 조치안 변경
  - 승인 후 새 커밋(SHA 변경)
  - diff 해시 불일치
  - 허용 경로 밖 파일
  - prod 파일 포함
  - Pod UID 변경
  - 알림이 resolved됨
  - Pod가 이미 정상
  - 같은 `action_id` 재요청, 동시 요청 2건
  - `match_method=time`
  - Kiro의 `assume-role` 시도
- 검증 방법:
  - 단위 테스트로 각 규칙을 확인한다.
  - 실제 환경에서 거부 사례를 시험한다.
  - CloudTrail, EKS Audit Log, GitHub 기록을 대조한다.
- 영향 저장소: IncidentOps, Infra(EKS Audit Log 활성화. 연동 변경이며 **[승인]** 필요)

## 단계 9. 필수 시나리오 4개
- 시나리오: Memory 오설정, 메모리 누수, 이미지 태그 오류, KEDA max 오설정
- 완료 기준: 시나리오마다 감지부터 정상화 검증까지 전 과정이 끝난다. 다음 시간을 실측한다.
  - 감지 시간
  - 조사 시작 시간
  - 보고까지 걸린 시간
  - 승인부터 복구까지 걸린 시간
  - 정상화 시간
- 검증 방법: `scenarios/` 절차에 따라 결과와 원본 기록을 보존한다.
- 영향 저장소: IncidentOps(결과), Config(Kiro PR)

## 단계 10. 후순위 시나리오와 보강
- 시나리오: 환경변수 오류, Readiness 오설정. 선택 시험: Node, Karpenter, App 장애
- 보강: Alloy journal 수집(Config 연동 변경, **[승인]**)
- 완료 기준: 감지와 보고를 확인한다.
- 영향 저장소: IncidentOps, Config
