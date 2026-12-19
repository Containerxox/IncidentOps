# agent (AWS Ops Agent 지침과 Skills)

- 단계: 3. **아직 내용이 없다.**
- `instructions.md`(예정): Agent definition에 넣을 공통 지침
  - 읽기 전용으로 동작한다.
  - 증거 S3 경로를 먼저 확인한다.
  - 확인된 사실과 추정을 구분한다.
  - 분류를 강제하지 않는다.
- `skills/<영역>/SKILL.md`(예정, 6MB 이하): 콘솔의 Knowledge > Skills에 올린다.
  - `common`: 사건 키, 증거 구조, 보고 형식
  - `kubernetes`: image-pull, oom(누수와 limit 오설정을 구분하고, 증거가 부족하면 "미분류"), crash, not-ready, rollout-stalled
  - `node`: 노드 조건, journal. 조사만 한다.
  - `autoscaling`: KEDA ScaledObject와 SQS FIFO 특성, Karpenter NodePool 한도
  - `application`: frontend Probe, backend 5xx·p95, relay·worker 큐 지표
