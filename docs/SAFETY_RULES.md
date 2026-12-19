# 안전 규칙: 자동 복구 금지 조건과 실행 전 재검증

승인 실행 Lambda(`lambdas/approval_executor`)는 아래 규칙을 **모두** 통과해야 조치를 실행한다. 하나라도 실패하면 실행하지 않는다. 실패 사유는 Slack 사건 스레드와 `actions/<INC>/<action_id>.json`에 기록한다.
Kiro Crew는 같은 규칙을 미리 확인해 조치안을 만들지만, 최종 판정은 Lambda만 한다. Kiro의 확인 결과는 신뢰하지 않는다.

## R1. 조사·사건 매칭이 불확실하면 자동 복구 금지
- 상태 표지의 `match_method`가 `body` 또는 `webhook_id`일 때만 조치안을 만들고 실행한다.
- 다음 경우는 **보고만** 한다. 조치안을 만들지 않고 실행도 하지 않는다.
  - `match_method=time`: 시간 상관 매칭만 성공한 경우
  - 후보가 2개 이상인 경우
  - 미매칭(`unmatched/`)인 경우
  - 사람이 수동으로 연결한 경우. 사람이 연결한 뒤 새로 조사를 시작했다면 그 조사의 매칭 결과로 판단한다.
- 하나의 조사 기록 안에 여러 INC가 나타나면 매칭 불확실로 본다.

## R2. Slack 승인 검증(공통)
- Lambda가 자신의 토큰으로 사건 스레드를 직접 다시 읽는다. Kiro가 보낸 내용은 쓰지 않는다.
- 승인 메시지는 다음을 모두 만족해야 한다.
  - 조치안 메시지보다 뒤에 있다.
  - `bot_id`가 없다.
  - `user`가 승인자 목록에 있다.
  - 문구가 정확히 `INC-xxx <workload> 승인`이다.
  - 유효 시간(30분 [가정]) 안이다.
- 승인 뒤에 조치안이 다시 올라왔으면 이전 승인은 무효다.
- 이미 소비된 승인(`ts`)은 다시 쓸 수 없다.

## R3. PR 병합 전 재검증
1. PR이 열려 있고 base가 `main`이다.
2. 현재 head SHA가 승인된 조치안의 SHA와 같다. 다르면 중단하고 다시 승인받아야 한다.
3. 현재 변경 파일 목록과 diff로 계산한 해시가 조치안의 diff 해시와 같다.
4. 변경 파일이 모두 허용 경로 안에 있다.
   - 허용 경로:
     - `apps/parking-guardian/overlays/dev/**`
     - `platform/karpenter-config/overlays/dev/**`
     - `platform/monitoring/overlays/dev/**`
   - 거부 경로: `**/prod/**`, `**/base/**`, `argocd/**`, `.github/**`, 그 밖의 모든 경로
   - 파일 삭제, 이름 변경, 권한 변경, 심볼릭 링크는 거부한다.
5. PR 작성자가 Kiro GitHub App이다.
6. 필수 검사 `check-render`가 성공 상태다.
7. GitHub가 병합 가능하다고 판단한다(`mergeable`).
- 모두 통과하면 Approver App이 승인된 SHA에 `incidentops/approval=success`를 기록하고 병합한다.
- 병합 결과로 merge SHA를 기록한다. 병합 뒤에는 Argo CD 동기화와 정상화 검증을 Kiro가 보고한다.

## R4. Pod 삭제 전 재검증
1. 네임스페이스가 `parking-guardian`이다.
2. 현재 Pod의 이름과 **UID**가 승인된 값과 같다. 다르면 이미 교체된 것이므로 중단한다.
3. Pod의 소유자가 Deployment의 ReplicaSet이다. 소유자가 없거나 Job이 만든 Pod면 거부한다.
4. 해당 INC의 알림이 Alertmanager API에서 아직 firing이다.
5. Pod가 여전히 장애 상태다. Ready=false이거나, 승인 당시의 waiting 또는 terminated reason이 그대로여야 한다.
6. 같은 워크로드에 Ready인 다른 Pod가 0개이면, 삭제로 서비스가 더 나빠질 수 있다는 경고를 Slack에 남긴 뒤 진행한다. 이 경우도 승인 범위 안의 조치다.
- 실행 명령은 `delete pod <name>` 한 가지뿐이다. 삭제 조건에 UID를 넣는다(`preconditions.uid`).

## R5. 중복 실행 방지
- `action_id` 객체를 `If-None-Match: *`로 생성하는 데 성공한 요청만 실행한다.
- Lambda 예약 동시성은 1이다.
- 같은 `action_id`의 재요청에는 이전 결과를 보고한다.

## R6. 저장소 범위
- Kiro는 Config 저장소에 PR만 만들 수 있다.
- App과 Infra 저장소는 자동으로 수정하지 않는다. 연동을 위한 변경은 사람이 사전 승인을 받아서 한다.

## 검증
- 각 규칙의 거부 사례를 단계 8에서 시험한다. 결과는 [VERIFICATION.md](VERIFICATION.md)에 기록한다.
