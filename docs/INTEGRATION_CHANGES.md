# Parking Guardian 저장소 연동 변경

- 아래 변경은 모두 **승인 전**이다.
- 각 항목은 해당 단계에서 사전 승인을 받은 뒤 사람이 PR로 반영한다.
- IncidentOps는 이 저장소들을 자동으로 수정하지 않는다. 단, Kiro가 Config Dev overlay에 PR을 만드는 복구 동작은 예외다.

| ID | 저장소 | 파일 | 변경 | 이유 | 단계 | 상태 |
|---|---|---|---|---|---|---|
| I1 | Config | `platform/monitoring/values.yaml` | Alertmanager 활성화, Slack 수신자 | 감지 경로 | 1 | 승인 전 |
| I2 | Config | `platform/monitoring/values.yaml` | Prometheus `externalLabels`(environment, cluster) | 사건 키 | 1 | 승인 전 |
| I3 | Config | `platform/monitoring/values.yaml` | Evidence Collector 수신자, 라우트, inhibit | Collector 연동 | 3·5 | 승인 전 |
| I4 | Config | `argocd/envs/dev/apps/incidentops.yaml`(신규) | IncidentOps `k8s/`를 배포하는 Argo Application | 배포 경로 | 2 | 승인 전 |
| I5 | Config | `pg-alerts.yaml`과 테스트 | 재사용 규칙에 `workload`, `fault_class` 라벨 추가 | 기존 규칙 재사용 | 2 | 승인 전 |
| I6 | Config | `.github/workflows/check-render.yml`(신규), `CODEOWNERS` | PR 검증 | 필수 검사 | 7 | 승인 전 |
| I7 | Config | GitHub 설정 | 브랜치 보호(`check-render`, `incidentops/approval`) | PR 게이트 | 7 | 승인 전 |
| I8 | Config | `platform/alloy/values.yaml`, `config.alloy` | journal 수집 | Node 증거 | 10 | 승인 전 |
| I9 | Infra | dev cluster tfvars | `eks_cluster_log_types`에 `audit` 추가(변수는 이미 있음) | 감사 추적 | 8 | 승인 전 |
| I10 | App 또는 GitHub 설정 | `build-push.yml` 또는 워크플로 활성 상태 | C안: Dev 자동 태그 갱신 제한 | CI 충돌 | 7 | 승인 전 |

## C안 영향 분석
### 확인된 사실 [확인]
- `capston/.github/workflows/build-push.yml`은 `develop` 브랜치 push 중 `backend/**`, `frontend/**`, 워크플로 자신이 바뀐 경우에만 실행된다.
- `update-config` 작업의 `CONFIG_PATH`는 `apps/parking-guardian/overlays/dev/env`로 고정돼 있다. Dev 태그 3줄만 바꾼다.
- Prod 태그(`overlays/prod/env`)는 CI가 바꾸지 않는다. 승격은 사람이 직접 한다.
- Dev와 Prod의 Argo CD 앱은 둘 다 Config `main`을 추적한다(`targetRevision: main`).

### 영향
- **Prod**: C안 자체는 Prod에 영향이 없다. CI는 원래 Prod 태그를 바꾸지 않는다.
- **브랜치 보호(I7)의 영향**: Config `main`에 보호를 켜면 **Prod 변경을 포함한 모든 Config 변경이 PR을 거쳐야 한다.** 이는 기존 운영 방식의 변화다.
  - 사람이 PR을 병합할 때도 필수 검사 `incidentops/approval`이 요구된다. 따라서 이 검사를 적용할 경로 범위를 정해야 한다. 이 부분은 단계 7에서 결정한다.
  - 예를 들어 IncidentOps PR이 아닌 경우의 처리 방식, 또는 저장소 관리자 우회 여부를 정해야 한다. 개인 저장소에서 관리자에게 bypass가 적용되는지는 [미확인]이다.
- **Dev**: 시험 기간에는 develop에 push해도 Dev 이미지 태그가 자동으로 바뀌지 않는다. Dev 이미지를 바꾸려면 사람이 Config PR로 태그를 수정한다.

### 적용 방법 후보
| 방법 | 내용 | 기존 코드 변경 | 부작용 | 되돌리기 |
|---|---|---|---|---|
| ① 워크플로 비활성화 | `gh workflow disable build-push.yml`(App 저장소) | 없음 | 이미지 빌드와 ECR push도 멈춘다 | `gh workflow enable` |
| ② 갱신 단계만 건너뛰기 | `update-config` 작업의 `if`에 저장소 변수 조건(예: `vars.CONFIG_AUTO_UPDATE != 'false'`) 추가 | App 워크플로 1줄 | 빌드는 계속된다 | 변수 삭제 |
- 추천은 ①이다. 시험 기간에는 App 변경이 거의 없고, 기존 코드를 바꾸지 않는다. 빌드가 필요하면 ②를 다시 검토한다.
- 적용 시점: 단계 7(브랜치 보호 설정) 직전. **별도 승인 후 적용한다.**
- 시험이 끝나면 ① 활성화를 되돌린다. 브랜치 보호를 계속 유지할지는 그때 다시 결정한다.
