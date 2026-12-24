package pipeline_test

// D45(2026-12-20): Collector 가 웹훅 인증 정보·Slack 봇 토큰을 Secrets Manager 에서 직접 읽는다.
// 조회는 선점 전에 한다. 조회에 실패하면 선점·외부 요청이 없고, 복구 뒤에도 조사·게시는 한 번뿐이다.

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/opsagent"
	tk "github.com/Containerxox/IncidentOps/collector/internal/testkit"
)

// 웹훅 비밀 조회 실패: 선점(investigation.json)도 요청도 없고, 단계 시도 1회만 기록된다. 복구 뒤 감시 루프가 한 번 보낸다.
func TestWebhookSecretFailureNoClaimNoRequestThenOnce(t *testing.T) {
	e := tk.NewEnv(t)
	e.Webhook.SetFail(1)
	e.Notify(tk.OOM())
	st := e.OOMState()
	if len(e.Transport.Calls()) != 0 || e.Raw(st.Prefix+"investigation.json") != "" {
		t.Fatal("조회 실패면 선점·요청이 없어야 한다", len(e.Transport.Calls()), e.Raw(st.Prefix+"investigation.json"))
	}
	if st.Steps["investigation"] != incident.StepPending || st.Attempts["investigation"] != 1 ||
		!strings.Contains(st.Errors["investigation"], "요청 미전송") {
		t.Fatal(st.Steps, st.Attempts, st.Errors)
	}
	e.Tick()
	e.Tick()
	if len(e.Transport.Calls()) != 1 || inv(e)["status"] != "sent" || e.OOMState().Steps["investigation"] != incident.StepDone {
		t.Fatal("복구 뒤 정확히 한 번", len(e.Transport.Calls()), inv(e))
	}
}

// 계속 실패: 기존 단계 재시도 한도(5회) 뒤 단계 실패. 웹훅은 한 번도 보내지 않고, 조사 기록이 rejected 로 남지 않는다.
func TestWebhookSecretPersistentFailureNeverSends(t *testing.T) {
	e := tk.NewEnv(t)
	e.Webhook.SetFail(100)
	e.Notify(tk.OOM())
	for range 6 {
		e.Tick()
	}
	st := e.OOMState()
	if len(e.Transport.Calls()) != 0 || st.Steps["investigation"] != incident.StepFailed || e.Raw(st.Prefix+"investigation.json") != "" {
		t.Fatal(len(e.Transport.Calls()), st.Steps, e.Raw(st.Prefix+"investigation.json"))
	}
}

// 이미 보냈지만 결과를 모르는(ambiguous) 조사: 뒤에 비밀 조회가 실패·복구돼도 다시 보내지 않는다.
func TestAmbiguousNotResentAfterSecretRecovery(t *testing.T) {
	e := tk.NewEnv(t)
	e.Transport.Responses = []any{&opsagent.AmbiguousError{Err: errors.New("timeout")}}
	e.Notify(tk.OOM())
	if inv(e)["status"] != "ambiguous" || len(e.Transport.Calls()) != 1 {
		t.Fatal(inv(e))
	}
	calls := e.Webhook.Calls()
	e.Webhook.SetFail(2)
	for range 3 {
		e.Clock.Advance(time.Minute)
		e.Tick()
	}
	if len(e.Transport.Calls()) != 1 || e.Webhook.Calls() != calls {
		t.Fatal("끝난 조사는 인증 정보를 다시 조회하지도, 다시 보내지도 않는다", len(e.Transport.Calls()), e.Webhook.Calls())
	}
}

// 동시 작업자 8개 + 첫 조회 실패: 조사는 한 번만(조건부 생성 유지)
func TestConcurrentWorkersWithSecretFailureSendOnce(t *testing.T) {
	e := tk.NewEnv(t)
	e.Webhook.SetFail(3)
	e.Apply(tk.OOM())
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); e.Pipeline.Run(e.Ctx, oomKey, "INC-001") }()
	}
	wg.Wait()
	for range 3 {
		e.Tick()
	}
	if len(e.Transport.Calls()) != 1 || e.OOMState().Steps["investigation"] != incident.StepDone {
		t.Fatal(len(e.Transport.Calls()), e.OOMState().Steps)
	}
}

// Slack 토큰 조회 실패: 예외 스레드를 선점하지 않고(thread 없음) 게시하지 않는다. 복구 뒤 루트 1개.
func TestSlackTokenFailureNoThreadClaimThenOneRoot(t *testing.T) {
	e := tk.NewEnv(t)
	e.Slack.SetTokenFail(1)
	e.Transport.Responses = []any{401} // 조사 거부 -> 자동화 예외(스레드가 필요하다)
	e.Notify(tk.OOM())
	st := e.OOMState()
	if st.Thread != nil || len(e.Slack.Posts()) != 0 || len(st.PendingNotices) != 1 {
		t.Fatal("토큰이 없으면 스레드를 선점하지 않는다", st.Thread, e.Slack.Posts(), st.PendingNotices)
	}
	e.Tick()
	e.Tick()
	st = e.OOMState()
	if e.Slack.Roots() != 1 || st.ThreadTS() == "" || len(st.PendingNotices) != 0 || notices(e, "조사 시작 거부") != 1 {
		t.Fatal(st.Thread, e.Slack.Posts())
	}
	for _, tok := range e.Slack.SentTokens() {
		if tok != tk.FakeBotToken {
			t.Fatal("조회한 토큰으로 게시한다", tok)
		}
	}
}

// 정식 스레드가 있을 때 답글: 토큰 조회 실패면 알림을 선점하지 않는다(pending 유지). 복구 뒤 한 번만.
func TestSlackTokenFailureReplyNotClaimedThenOnce(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	e.BindApprovalThread(oomKey, "INC-001")
	e.Slack.SetTokenFail(1)
	e.Notify(tk.OOM(tk.Resolved("2026-12-19T03:10:00Z")))
	st := e.OOMState()
	if len(e.Slack.Posts()) != 0 || len(st.PendingNotices) != 1 || st.PendingNotices[0].ClaimedAt != "" {
		t.Fatal("토큰이 없으면 알림을 선점·게시하지 않는다", e.Slack.Posts(), st.PendingNotices)
	}
	e.Tick()
	e.Tick()
	if p := e.Slack.Posts(); len(p) != 1 || !strings.Contains(p[0].Text, "해소") || len(e.OOMState().PendingNotices) != 0 {
		t.Fatal(p, e.OOMState().PendingNotices)
	}
}

// 정보성 알림만 있고 정식 스레드가 없으면 게시할 것이 없으므로 토큰도 조회하지 않는다.
func TestInfoOnlyNoticeDoesNotFetchToken(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	e.Notify(tk.OOM(tk.Resolved("2026-12-19T03:10:00Z")))
	if e.Slack.TokenCalls() != 0 || len(e.Slack.Posts()) != 0 {
		t.Fatal(e.Slack.TokenCalls(), e.Slack.Posts())
	}
}

// 비밀 값이 S3 상태·증거·조사 기록 어디에도 남지 않는다(실패 기록 포함)
func TestSecretValuesNotStored(t *testing.T) {
	e := tk.NewEnv(t)
	e.Webhook.SetFail(1)
	e.Slack.SetTokenFail(1)
	e.Transport.Responses = []any{401}
	e.Notify(tk.OOM())
	e.Tick()
	e.Tick()
	if len(e.Slack.Posts()) == 0 || len(e.Transport.Calls()) != 1 {
		t.Fatal("모든 경로가 실제로 실행돼야 의미가 있다", e.Slack.Posts(), len(e.Transport.Calls()))
	}
	for _, k := range e.Store.Keys() {
		raw := e.Raw(k)
		for _, bad := range []string{tk.FakeBotToken, "s3cr3t", "webhook.example"} {
			if strings.Contains(raw, bad) {
				t.Fatalf("%s 에 %q 가 저장됐다", k, bad)
			}
		}
	}
	for _, p := range e.Slack.Posts() {
		if strings.Contains(p.Text, tk.FakeBotToken) || strings.Contains(p.Text, "s3cr3t") {
			t.Fatal("게시글에 비밀", p.Text)
		}
	}
}

// 5회 모두 실패해 failed 가 된 뒤: 비밀이 정상화돼도 감시 루프는 다시 처리하지 않는다. 대신 운영자에게 한 번 알린다.
func TestWebhookSecretExhaustedReportsOnceAndNotResumed(t *testing.T) {
	e := tk.NewEnv(t)
	e.Webhook.SetFail(5)
	e.Notify(tk.OOM())
	for range 3 {
		e.Clock.Advance(time.Minute)
		e.Tick()
	}
	if st := e.OOMState(); st.Attempts["investigation"] != 4 || st.Steps["investigation"] != incident.StepPending || len(e.Slack.Posts()) != 0 {
		t.Fatal("4회까지는 재시도 중이라 알리지 않는다", st.Attempts, st.Steps, e.Slack.Posts())
	}
	e.Clock.Advance(time.Minute)
	e.Tick()
	calls := e.Webhook.Calls() // 이제부터 비밀 조회는 정상이다(FlakySecret 의 실패 5회를 다 썼다)
	for range 30 {
		e.Clock.Advance(time.Minute)
		if e.Tick() != 0 {
			t.Fatal("failed 단계는 다시 넣지 않는다")
		}
	}
	st := e.OOMState()
	if calls != 5 || e.Webhook.Calls() != calls || len(e.Transport.Calls()) != 0 || st.Steps["investigation"] != incident.StepFailed {
		t.Fatal(calls, e.Webhook.Calls(), len(e.Transport.Calls()), st.Steps)
	}
	if e.Slack.Roots() != 1 || len(e.Slack.Posts()) != 1 || notices(e, "조사 시작 실패") != 1 || notices(e, "웹훅 인증 정보 조회 실패") != 1 {
		t.Fatal("운영자 알림 1건", e.Slack.Posts())
	}
}

// Secrets Manager 전체 장애: Slack 토큰도 못 읽으면 알림은 대기열에 남고(횟수 제한 없음), 정상화된 뒤 한 번 게시된다.
func TestExhaustedReportWaitsForSlackToken(t *testing.T) {
	e := tk.NewEnv(t)
	e.Webhook.SetFail(100)
	e.Slack.SetTokenFail(1000)
	e.Notify(tk.OOM())
	for range 30 {
		e.Clock.Advance(time.Minute)
		e.Tick()
	}
	if st := e.OOMState(); len(e.Slack.Posts()) != 0 || len(st.PendingNotices) != 1 || st.Thread != nil {
		t.Fatal(e.Slack.Posts(), st.PendingNotices, st.Thread)
	}
	e.Webhook.SetFail(0)
	e.Slack.SetTokenFail(0)
	for range 3 {
		e.Clock.Advance(time.Minute)
		e.Tick()
	}
	if e.Slack.Roots() != 1 || len(e.Slack.Posts()) != 1 || notices(e, "조사 시작 실패") != 1 || len(e.Transport.Calls()) != 0 {
		t.Fatal(e.Slack.Posts(), len(e.Transport.Calls()))
	}
}
