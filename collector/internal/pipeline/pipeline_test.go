package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/opsagent"
	"github.com/Containerxox/IncidentOps/collector/internal/store"
	tk "github.com/Containerxox/IncidentOps/collector/internal/testkit"
)

var oomKey = tk.StateKey("oom", "inference-worker")

func inv(e *tk.Env) map[string]any { return e.JSON(e.OOMState().Prefix + "investigation.json") }

func notices(e *tk.Env, substr string) int {
	n := 0
	for _, p := range e.Slack.Posts() {
		if strings.Contains(p.Text, substr) {
			n++
		}
	}
	return n
}

func TestFullPipelineOnce(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	st := e.OOMState()
	for _, s := range incident.Steps {
		if st.Steps[s] != incident.StepDone {
			t.Fatal(st.Steps)
		}
	}
	// 2026-12-19 개정: 정상 사건은 Slack 에 게시하지 않는다(최초 보고는 Kiro). 이전 기대값: 루트 1개, slack_ts 있음
	if len(e.Transport.Calls()) != 1 || inv(e)["status"] != "sent" || len(e.Slack.Posts()) != 0 || st.Thread != nil || len(e.Summary.Items) != 1 {
		t.Fatal(len(e.Transport.Calls()), inv(e), e.Slack.Posts())
	}
	m := e.JSON(st.Prefix + "manifest.json")
	if m["incident_id"] != "INC-001" || !strings.Contains(e.Raw(st.Prefix+"evidence/alert.json"), "IO-oom") {
		t.Fatal(m)
	}
}

func TestRepeatedAlertsDoNotRetriggerInvestigation(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	for range 5 { // 15분마다 반복, 재전송
		e.Clock.Advance(15 * time.Minute)
		e.Notify(tk.OOM())
	}
	e.Tick()
	// 75분 동안 task_id 가 연결되지 않았으므로 조사 미시작 예외 1건만 생긴다(개정 전: 사건 스레드 1개)
	if len(e.Transport.Calls()) != 1 || e.Slack.Roots() != 1 || notices(e, "조사 시작 확인 안 됨") != 1 {
		t.Fatal(len(e.Transport.Calls()), e.Slack.Posts())
	}
}

func TestReopenDoesNotRetriggerInvestigation(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	e.Notify(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
	// 개정: 해소·재발은 정보성 알림이라 정식 스레드(Kiro 보고서)가 등록될 때까지 기다린다
	if len(e.Slack.Posts()) != 0 {
		t.Fatal(e.Slack.Posts())
	}
	ts := e.BindApprovalThread(oomKey, "INC-001")
	e.Clock.Advance(10 * time.Minute)
	e.Notify(tk.OOM(tk.Starts("2026-12-19T03:09:00Z")))
	if len(e.Transport.Calls()) != 1 || notices(e, "[해소]") != 1 || notices(e, "[재발]") != 1 {
		t.Fatal(len(e.Transport.Calls()), e.Slack.Posts())
	}
	for _, p := range e.Slack.Posts() {
		if p.ThreadTS != ts {
			t.Fatal("알림 문구는 같은 스레드에", p)
		}
	}
}

func TestNewIncidentAfterCooldownTriggersNewInvestigation(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	e.Notify(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
	e.Clock.Advance(45 * time.Minute)
	e.Notify(tk.OOM(tk.Starts("2026-12-19T03:44:00Z")))
	if ids := e.Transport.IncidentIDs(); len(ids) != 2 || ids[0] != "INC-001" || ids[1] != "INC-002" {
		t.Fatal(ids)
	}
}

// 같은 INC 를 여러 작업자(다른 Pod·재시작 직후 감시 루프)가 동시에 처리해도 웹훅과 스레드는 1번.
func TestConcurrentPipelinesCallWebhookOnce(t *testing.T) {
	e := tk.NewEnv(t)
	e.Transport.Gate = make(chan struct{})
	e.Apply(tk.OOM())
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); e.Pipeline.Run(e.Ctx, oomKey, "INC-001") }()
	}
	time.Sleep(50 * time.Millisecond)
	close(e.Transport.Gate)
	wg.Wait()
	if len(e.Transport.Calls()) != 1 || len(e.Slack.Posts()) != 0 {
		t.Fatal(len(e.Transport.Calls()), e.Slack.Posts())
	}
}

// 강제 경합: 두 작업자가 모두 "조사 기록 없음"을 읽은 뒤 동시에 선점한다. If-None-Match 때문에 한쪽만 웹훅을 보낸다.
// Barrier 는 쓰기(put) 직전에 둔다. 읽기 직전에 두면 한쪽이 읽기·쓰기를 먼저 끝내 경합이 생기지 않는다(음성 대조 M1 에서 발견).
func TestForcedRaceOnInvestigationClaim(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM())
	for _, s := range []string{"evidence", "summary"} {
		_, _ = e.Mgr.Mutate(e.Ctx, oomKey, "INC-001", func(st *incident.State) bool { st.Steps[s] = incident.StepDone; return true })
	}
	e.Store.Hook = tk.Barrier(2, func(op, key string) bool { return op == "put" && strings.HasSuffix(key, "investigation.json") })
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); e.Pipeline.Run(e.Ctx, oomKey, "INC-001") }()
	}
	wg.Wait()
	e.Store.Hook = nil
	if len(e.Transport.Calls()) != 1 || e.OOMState().Steps["investigation"] != incident.StepDone {
		t.Fatal(len(e.Transport.Calls()), e.OOMState().Steps)
	}
}

// 요청 2: 5xx 는 처리됐을 수 있으므로 기본 정책에서는 다시 보내지 않는다(ambiguous + Slack 보고).
func TestServerErrorIsAmbiguousNotRetried(t *testing.T) {
	e := tk.NewEnv(t)
	e.Transport.Responses = []any{503}
	e.Notify(tk.OOM())
	if len(e.Transport.Calls()) != 1 || inv(e)["status"] != "ambiguous" || notices(e, "조사 시작 여부 확인 필요") != 1 || notices(e, "HTTP 503") != 1 {
		t.Fatal(len(e.Transport.Calls()), inv(e), e.Slack.Posts())
	}
	e.Clock.Advance(30 * time.Minute)
	e.Notify(tk.OOM())
	e.Tick()
	if len(e.Transport.Calls()) != 1 {
		t.Fatal("감시 루프·반복 알림도 다시 보내지 않는다")
	}
}

func TestRetry5xxWhenEnabled(t *testing.T) {
	e := tk.NewEnv(t)
	e.Agent.Retry5xx = true
	e.Transport.Responses = []any{503, 200}
	e.Notify(tk.OOM())
	if len(e.Transport.Calls()) != 2 || inv(e)["status"] != "sent" || len(e.Sleeps()) != 1 {
		t.Fatal(len(e.Transport.Calls()), inv(e))
	}
	for _, id := range e.Transport.IncidentIDs() {
		if id != "INC-001" {
			t.Fatal("재시도는 같은 incidentId", id)
		}
	}
}

func TestConnectionFailureRetriedThenFailed(t *testing.T) {
	e := tk.NewEnv(t)
	ns := &opsagent.NotSentError{Err: errors.New("connection refused")}
	e.Transport.Responses = []any{ns, ns, ns}
	e.Notify(tk.OOM())
	if len(e.Transport.Calls()) != 3 || inv(e)["status"] != "failed" || notices(e, "조사 시작 실패") != 1 {
		t.Fatal(len(e.Transport.Calls()), inv(e))
	}
	e.Tick()
	if len(e.Transport.Calls()) != 3 {
		t.Fatal("감시 루프가 다시 보내지 않는다")
	}
}

func TestTimeoutIsNotRetried(t *testing.T) {
	e := tk.NewEnv(t)
	e.Transport.Responses = []any{&opsagent.AmbiguousError{Err: errors.New("timeout")}}
	e.Notify(tk.OOM())
	if len(e.Transport.Calls()) != 1 || inv(e)["status"] != "ambiguous" || notices(e, "조사 시작 여부 확인 필요") != 1 {
		t.Fatal(len(e.Transport.Calls()), inv(e))
	}
	e.Clock.Advance(30 * time.Minute)
	e.Notify(tk.OOM())
	e.Tick()
	if len(e.Transport.Calls()) != 1 {
		t.Fatal(len(e.Transport.Calls()))
	}
}

func TestClientErrorRejected(t *testing.T) {
	e := tk.NewEnv(t)
	e.Transport.Responses = []any{401}
	e.Notify(tk.OOM())
	if len(e.Transport.Calls()) != 1 || inv(e)["status"] != "rejected" || notices(e, "조사 시작 거부") != 1 {
		t.Fatal(inv(e))
	}
}

// 선점 직후 프로세스가 죽은 상황: 5분 뒤 감시 루프가 ambiguous 로 바꾸고, 웹훅은 보내지 않는다.
func TestStaleClaimBecomesAmbiguousWithoutResend(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM())
	st := e.OOMState()
	b, _ := json.Marshal(map[string]any{"status": "claimed", "claimed_at": "2026-12-19T03:00:00.000Z"})
	_, _ = e.Store.Put(e.Ctx, st.Prefix+"investigation.json", b, store.Cond{IfNoneMatch: true})
	e.Tick()
	if e.OOMState().Steps["investigation"] != incident.StepPending || len(e.Transport.Calls()) != 0 {
		t.Fatal("아직 다른 작업자가 진행 중일 수 있다")
	}
	e.Clock.Advance(6 * time.Minute)
	e.Tick()
	if len(e.Transport.Calls()) != 0 || inv(e)["status"] != "ambiguous" || e.OOMState().Steps["investigation"] != incident.StepDone {
		t.Fatal(inv(e))
	}
}

// 200 응답 뒤 작업 큐가 돌기 전에 죽은 상황: 상태에 pending 이 남아 감시 루프가 이어서 한다.
func TestCrashAfterResponseRecoveredByWatcher(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM())
	if e.Tick() != 1 || len(e.Transport.Calls()) != 1 || e.OOMState().Steps["investigation"] != incident.StepDone {
		t.Fatal(e.OOMState().Steps)
	}
	if e.Tick() != 0 {
		t.Fatal("끝난 사건은 다시 넣지 않는다")
	}
}

// 개정 전: slack_thread 단계 실패가 조사를 막지 않는다. 개정 후: Slack 단계가 없으므로 같은 목적을 예외 루트 게시 실패로 확인한다.
// 예외 루트 게시가 실패해도 조사·웹훅은 다시 보내지 않고, 알림은 대기열에 남아 감시 루프가 다시 게시한다(루트는 1개).
func TestSlackFailureRetriedAndInvestigationNotBlocked(t *testing.T) {
	e := tk.NewEnv(t)
	e.Slack.SetFail(1)
	e.Transport.Responses = []any{503}
	e.Notify(tk.OOM())
	st := e.OOMState()
	if st.Thread == nil || st.Thread.Status != incident.ThreadFailed || len(st.PendingNotices) != 1 ||
		st.Steps["investigation"] != incident.StepDone || len(e.Transport.Calls()) != 1 {
		t.Fatal("Slack 장애가 조사를 막지 않는다", st.Steps, st.Thread)
	}
	e.Tick()
	st = e.OOMState()
	if st.ThreadTS() == "" || e.Slack.Roots() != 1 || len(st.PendingNotices) != 0 || len(e.Transport.Calls()) != 1 {
		t.Fatal(st.Thread, e.Slack.Posts())
	}
}

func TestNoTaskNoticeOnce(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	e.Clock.Advance(11 * time.Minute)
	e.Tick()
	e.Clock.Advance(5 * time.Minute)
	e.Tick()
	if notices(e, "조사 시작 확인 안 됨") != 1 {
		t.Fatal(e.Slack.Posts())
	}
}

func TestNoTaskNoticeSkippedWhenTaskLinked(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	_, _ = e.Mgr.Mutate(e.Ctx, oomKey, "INC-001", func(s *incident.State) bool { // 이벤트 처리 Lambda(L4)가 매칭 후 기록
		id, m := "t-1", "body"
		s.TaskID, s.MatchMethod = &id, &m
		return true
	})
	e.Clock.Advance(11 * time.Minute)
	e.Tick()
	if notices(e, "조사 시작 확인 안 됨") != 0 {
		t.Fatal(e.Slack.Posts())
	}
}

// 요청 6: 웹훅 응답의 ID 는 후보로만 남기고, 확정 조사 ID(task_id·match_method)로 쓰지 않는다.
func TestWebhookResponseIDIsNotConfirmedTaskID(t *testing.T) {
	e := tk.NewEnv(t)
	e.Transport.Body = []byte(`{"taskId":"t-123"}`)
	e.Notify(tk.OOM())
	st := e.OOMState()
	if st.TaskID != nil || st.MatchMethod != nil || st.WebhookResponseID != "t-123" || st.Investigation.ResponseID != "t-123" {
		t.Fatal(st.TaskID, st.MatchMethod, st.WebhookResponseID)
	}
	if rec := inv(e); rec["response_id_verified"] != false {
		t.Fatal(rec)
	}
	e.Clock.Advance(11 * time.Minute)
	e.Tick()
	if notices(e, "조사 시작 확인 안 됨") != 1 {
		t.Fatal("후보 ID 만 있으면 여전히 미확정으로 보고한다")
	}
}

// 요청 5: 증거 파일을 S3 에 저장하지 못하면 조사를 시작하지 않는다.
func TestEvidenceStoreFailureBlocksInvestigation(t *testing.T) {
	e := tk.NewEnv(t)
	e.Store.Hook = func(op, key string) error {
		if op == "put" && strings.Contains(key, "/evidence/") {
			return errors.Join(store.ErrUnavailable, errors.New("AccessDenied"))
		}
		return nil
	}
	e.Notify(tk.OOM())
	st := e.OOMState()
	if st.Steps["evidence"] != incident.StepPending || st.Steps["investigation"] != incident.StepPending || len(e.Transport.Calls()) != 0 {
		t.Fatal("증거가 저장될 때까지 조사는 기다린다", st.Steps)
	}
	for range 5 {
		e.Clock.Advance(time.Minute)
		e.Tick()
	}
	st = e.OOMState()
	if st.Steps["evidence"] != incident.StepFailed || st.Steps["investigation"] != incident.StepSkipped || len(e.Transport.Calls()) != 0 {
		t.Fatal(st.Steps, st.Attempts)
	}
	if notices(e, "조사 시작 안 함") != 1 || notices(e, "저장에 실패했습니다") != 1 || e.Slack.Roots() != 1 || e.Raw(st.Prefix+"investigation.json") != "" {
		t.Fatal(e.Slack.Posts())
	}
	// 저장소가 회복돼도 이미 포기한 단계를 다시 열지 않는다(사람이 판단)
	e.Store.Hook = nil
	e.Tick()
	if len(e.Transport.Calls()) != 0 {
		t.Fatal(len(e.Transport.Calls()))
	}
}

// 증거 수집의 부분 실패(소스 오류)는 기록만 하고 조사는 시작한다.
func TestPartialEvidenceFailureStillInvestigates(t *testing.T) {
	e := tk.NewEnv(t)
	e.Evidence.Bundle.Errors = []string{"prom:memory_limit: timeout"}
	e.Notify(tk.OOM())
	st := e.OOMState()
	// 개정: 정상 사건은 Slack 게시가 없으므로 수집 실패 건수는 CloudWatch 요약과 상태로 확인한다
	if len(e.Transport.Calls()) != 1 || st.EvidenceSummary.Errors != 1 || e.Summary.Items[0]["evidence_errors"] != 1 || len(e.Slack.Posts()) != 0 {
		t.Fatal(st.EvidenceSummary, e.Summary.Items)
	}
}

// 종료 신호로 웹훅을 보내기 전에 취소되면 선점을 풀고(released), 다음 작업자가 정확히 한 번 보낸다.
func TestShutdownBeforeSendReleasesClaim(t *testing.T) {
	e := tk.NewEnv(t)
	e.Transport.Gate = make(chan struct{})
	e.Apply(tk.OOM())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Pipeline.Run(ctx, oomKey, "INC-001"); close(done) }()
	// 고정 시간(sleep)이 아니라 선점 기록이 생길 때까지 기다린다: -race 로 느려지면 선점 전에 취소돼 테스트가 흔들렸다
	claimKey := e.OOMState().Prefix + "investigation.json"
	for i := 0; !strings.Contains(e.Raw(claimKey), `"claimed"`); i++ {
		if i > 500 {
			t.Fatal("조사 선점까지 가지 못했다")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel() // SIGTERM 후 작업 마감 초과(선점 뒤, 웹훅 전송 전)
	<-done
	if len(e.Transport.Calls()) != 0 || inv(e)["status"] != "released" || e.OOMState().Steps["investigation"] != incident.StepPending {
		t.Fatal(inv(e), e.OOMState().Steps)
	}
	close(e.Transport.Gate)
	e.Tick() // 다음 Pod 의 감시 루프
	if len(e.Transport.Calls()) != 1 || inv(e)["status"] != "sent" {
		t.Fatal(len(e.Transport.Calls()), inv(e))
	}
	e.Tick()
	if len(e.Transport.Calls()) != 1 {
		t.Fatal("한 번만")
	}
}

func TestWebhookPayloadAndSignature(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	c := e.Transport.Calls()[0]
	var p opsagent.Payload
	_ = json.Unmarshal(c.Body, &p)
	if p.EventType != "incident" || p.Action != "created" || p.IncidentID != "INC-001" || p.Priority != "HIGH" ||
		!strings.HasPrefix(p.Title, "[INC-001] oom: parking-guardian/inference-worker") || p.Data["s3_prefix"] != "incidents/2026/12/INC-001/" {
		t.Fatal(p)
	}
	if c.Headers["x-amzn-event-signature"] != opsagent.Sign("s3cr3t", c.Headers["x-amzn-event-timestamp"], c.Body) {
		t.Fatal("서명")
	}
}

func TestDescriptionMaskedAndTruncated(t *testing.T) {
	e := tk.NewEnv(t)
	e.Pipeline.DescriptionMaxChars = 200
	e.Evidence.Bundle.Highlights = []string{"password=topsecret " + strings.Repeat("x", 500)}
	e.Notify(tk.OOM())
	var p opsagent.Payload
	_ = json.Unmarshal(e.Transport.Calls()[0].Body, &p)
	if strings.Contains(p.Description, "topsecret") || len([]rune(p.Description)) > 200 {
		t.Fatal(len(p.Description))
	}
}

// 요청 4: Slack 메시지에도 마스킹(라벨·요약 문장에서 온 값).
func TestSlackMessagesMasked(t *testing.T) {
	e := tk.NewEnv(t)
	e.Evidence.Bundle.Highlights = []string{"Event BackOff: token=abc123 X-Device-Key: dk9"}
	e.Transport.Responses = []any{503} // 개정: 정상 사건은 게시하지 않으므로 예외 루트로 확인한다
	e.Notify(tk.OOM(tk.Label("alertname", "IO-oom password=pw1")))
	if e.Slack.Roots() != 1 {
		t.Fatal(e.Slack.Posts())
	}
	for _, p := range e.Slack.Posts() {
		for _, s := range []string{"abc123", "dk9", "pw1"} {
			if strings.Contains(p.Text, s) {
				t.Fatalf("Slack 메시지에 %q 가 남았다: %s", s, p.Text)
			}
		}
	}
	if s := e.Raw(oomKey); strings.Contains(s, "abc123") || strings.Contains(s, "pw1") {
		t.Fatal("상태 JSON", s)
	}
}
