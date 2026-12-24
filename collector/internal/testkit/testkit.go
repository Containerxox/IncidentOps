// Package testkit 은 테스트 공용 가짜 객체다. 실제 AWS·Slack·Kubernetes·Ops Agent 에 연결하지 않는다(테스트에서만 import 한다).
package testkit

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/evidence"
	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/opsagent"
	"github.com/Containerxox/IncidentOps/collector/internal/pipeline"
	"github.com/Containerxox/IncidentOps/collector/internal/secret"
	"github.com/Containerxox/IncidentOps/collector/internal/store"
)

// T0 는 시험 기준 시각이다.
var T0 = time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)

// Clock 은 바꿀 수 있는 시계다.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

func NewClock() *Clock { return &Clock{t: T0} }

func (c *Clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

func (c *Clock) Advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// Post 는 Slack 게시 기록이다.
type Post struct{ Text, ThreadTS string }

// Slack 은 가짜 Slack 이다. Fail 이 양수면 그 횟수만큼 실패한다.
// Before 가 있으면 게시 직전에(잠금 밖에서) 호출한다. 게시 도중의 경합을 강제할 때 쓴다.
// TokenFail 이 양수면 그 횟수만큼 토큰 조회가 실패한다(비밀 조회 장애 흉내). Tokens 는 조회 횟수다.
type Slack struct {
	mu        sync.Mutex
	posts     []Post
	Fail      int
	TokenFail int
	tokens    int
	sentToken []string
	Before    func(text, thread string)
}

// FakeBotToken 은 가짜 Slack 봇 토큰이다(누출 시험에서 찾는다).
const FakeBotToken = "xoxb-fake-bot-token-0000"

func (s *Slack) Token(context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens++
	if s.TokenFail > 0 {
		s.TokenFail--
		return "", fmt.Errorf("%w: AccessDeniedException", secret.ErrUnavailable)
	}
	return FakeBotToken, nil
}

func (s *Slack) SetTokenFail(n int) { s.mu.Lock(); s.TokenFail = n; s.mu.Unlock() }

// TokenCalls 는 토큰 조회 횟수다.
func (s *Slack) TokenCalls() int { s.mu.Lock(); defer s.mu.Unlock(); return s.tokens }

// SentTokens 는 게시에 쓰인 토큰 목록이다.
func (s *Slack) SentTokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.sentToken...)
}

func (s *Slack) Post(_ context.Context, token, text, thread string) (string, error) {
	if token == "" {
		return "", fmt.Errorf("slack: 토큰 없음")
	}
	if s.Before != nil {
		s.Before(text, thread)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Fail > 0 {
		s.Fail--
		return "", fmt.Errorf("slack down")
	}
	s.posts = append(s.posts, Post{text, thread})
	s.sentToken = append(s.sentToken, token)
	return fmt.Sprintf("1700000000.%06d", len(s.posts)), nil
}

func (s *Slack) SetFail(n int) { s.mu.Lock(); s.Fail = n; s.mu.Unlock() }

// Posts 는 게시 기록 사본이다.
func (s *Slack) Posts() []Post {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Post(nil), s.posts...)
}

// Roots 는 사건 스레드 첫 메시지(답글이 아닌 글) 수다.
func (s *Slack) Roots() int {
	n := 0
	for _, p := range s.Posts() {
		if p.ThreadTS == "" {
			n++
		}
	}
	return n
}

// FlakySecret 은 Fail 횟수만큼 실패하는 비밀이다. Calls 는 조회 횟수다.
type FlakySecret struct {
	mu    sync.Mutex
	Value string
	Fail  int
	calls int
}

func (f *FlakySecret) Get(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.Fail > 0 {
		f.Fail--
		return "", fmt.Errorf("%w: AccessDeniedException", secret.ErrUnavailable)
	}
	return f.Value, nil
}

func (f *FlakySecret) SetFail(n int) { f.mu.Lock(); f.Fail = n; f.mu.Unlock() }

func (f *FlakySecret) Calls() int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls }

// Summary 는 가짜 CloudWatch 요약이다.
type Summary struct {
	mu    sync.Mutex
	Items []map[string]any
}

func (s *Summary) Put(_ context.Context, m map[string]any, _ time.Time) error {
	s.mu.Lock()
	s.Items = append(s.Items, m)
	s.mu.Unlock()
	return nil
}

// Call 은 웹훅 호출 기록이다.
type Call struct {
	Headers map[string]string
	Body    []byte
}

// Transport 는 웹훅 서버 흉내다. Responses 의 각 항목: int(상태 코드) 또는 error. 다 쓰면 200.
// Gate 가 있으면 닫힐 때까지 기다린다(그사이 ctx 가 끝나면 "요청 미전송").
type Transport struct {
	mu        sync.Mutex
	Responses []any
	Body      []byte
	Gate      chan struct{}
	calls     []Call
}

func (t *Transport) Do(ctx context.Context, _ string, h map[string]string, body []byte) (int, []byte, error) {
	if t.Gate != nil {
		select {
		case <-t.Gate:
		case <-ctx.Done():
			return 0, nil, &opsagent.NotSentError{Err: ctx.Err()}
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.calls = append(t.calls, Call{h, body})
	resp := t.Body
	if resp == nil {
		resp = []byte(`{"ok":true}`)
	}
	if len(t.Responses) == 0 {
		return 200, resp, nil
	}
	r := t.Responses[0]
	t.Responses = t.Responses[1:]
	if err, ok := r.(error); ok {
		return 0, nil, err
	}
	return r.(int), resp, nil
}

// Calls 는 호출 기록 사본이다.
func (t *Transport) Calls() []Call {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]Call(nil), t.calls...)
}

// IncidentIDs 는 호출 본문의 incidentId 목록이다.
func (t *Transport) IncidentIDs() []string {
	var ids []string
	for _, c := range t.Calls() {
		var p opsagent.Payload
		_ = json.Unmarshal(c.Body, &p)
		ids = append(ids, p.IncidentID)
	}
	return ids
}

// Evidence 는 정해진 결과를 돌려주는 가짜 수집기다.
type Evidence struct {
	mu     sync.Mutex
	Bundle evidence.Bundle
	calls  int
}

func (e *Evidence) Collect(context.Context, *incident.State) evidence.Bundle {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls++
	return e.Bundle
}

func (e *Evidence) Count() int { e.mu.Lock(); defer e.mu.Unlock(); return e.calls }

// Opt 는 알림 옵션이다.
type Opt func(*incident.RawAlert)

func Status(s string) Opt   { return func(a *incident.RawAlert) { a.Status = s } }
func FP(s string) Opt       { return func(a *incident.RawAlert) { a.Fingerprint = s } }
func Starts(s string) Opt   { return func(a *incident.RawAlert) { a.StartsAt = s } }
func Ends(s string) Opt     { return func(a *incident.RawAlert) { a.EndsAt = s } }
func Label(k, v string) Opt { return func(a *incident.RawAlert) { a.Labels[k] = v } }
func Resolved(ends string) Opt {
	return func(a *incident.RawAlert) { a.Status, a.EndsAt = "resolved", ends }
}

// Alert 는 L1 규칙 라벨을 가진 알림이다.
func Alert(fc, workload string, opts ...Opt) incident.RawAlert {
	a := incident.RawAlert{Status: "firing", StartsAt: "2026-12-19T02:59:00Z", EndsAt: "0001-01-01T00:00:00Z",
		Fingerprint: "fp-" + workload + "-" + fc,
		Labels: map[string]string{"alertname": "IO-" + fc, "severity": "critical", "incidentops": "true", "environment": "dev",
			"cluster": "pg-dev", "namespace": "parking-guardian", "workload": workload, "fault_class": fc}}
	for _, o := range opts {
		o(&a)
	}
	return a
}

// OOM 은 기본 시험 알림(inference-worker OOM)이다.
func OOM(opts ...Opt) incident.RawAlert { return Alert("oom", "inference-worker", opts...) }

// StateKey 는 사건 상태 키다.
func StateKey(fc, workload string) string {
	return "state/open/dev/pg-dev/parking-guardian/" + workload + "/" + fc + ".json"
}

// Env 는 시험 환경 한 벌이다. 작업 큐 대신 파이프라인을 동기로 실행한다(Notify, Watcher).
type Env struct {
	T         testing.TB
	Ctx       context.Context
	Clock     *Clock
	Store     *store.Memory
	Mgr       *incident.Manager
	Slack     *Slack
	Summary   *Summary
	Transport *Transport
	Agent     *opsagent.Client
	Webhook   *FlakySecret // 웹훅 서명 비밀(실패 횟수를 바꿔 조회 장애를 흉내 낸다)
	Evidence  *Evidence
	Pipeline  *pipeline.Pipeline
	Watcher   *pipeline.Watcher

	mu     sync.Mutex
	sleeps []time.Duration
}

// SyncQueue 는 넣는 즉시 실행하는 Submitter 다.
type SyncQueue struct{ Env *Env }

func (q SyncQueue) Submit(j pipeline.Job) bool {
	q.Env.Pipeline.Run(q.Env.Ctx, j.StateKey, j.IncidentID)
	return true
}

// NewEnv 는 시험 환경을 만든다.
func NewEnv(t testing.TB) *Env {
	e := &Env{T: t, Ctx: context.Background(), Clock: NewClock(), Store: store.NewMemory(), Slack: &Slack{}, Summary: &Summary{}, Transport: &Transport{}}
	e.Mgr = &incident.Manager{Store: e.Store, Env: "dev", Cluster: "pg-dev", Cooldown: 30 * time.Minute, Now: e.Clock.Now}
	e.Webhook = &FlakySecret{Value: "s3cr3t"}
	e.Agent = &opsagent.Client{URL: secret.Static("https://webhook.example/x"), Secret: e.Webhook,
		Transport: e.Transport, MaxAttempts: 3, Now: e.Clock.Now,
		Sleep: func(ctx context.Context, d time.Duration) error {
			e.mu.Lock()
			e.sleeps = append(e.sleeps, d)
			e.mu.Unlock()
			return ctx.Err()
		}}
	e.Evidence = &Evidence{Bundle: evidence.Bundle{Files: map[string]any{"alert": map[string]any{"alertname": "IO-oom"}},
		Highlights: []string{"inference-worker-1/inference-worker: waiting(CrashLoopBackOff), last=OOMKilled, restarts=4"}}}
	e.Pipeline = &pipeline.Pipeline{Mgr: e.Mgr, Store: e.Store, Evidence: e.Evidence, Slack: e.Slack, Summary: e.Summary, Agent: e.Agent,
		Bucket: "incidentops-evidence-yh", Channel: "C0INCIDENT", StepMaxAttempts: 5, ClaimStaleAfter: 5 * time.Minute, DescriptionMaxChars: 4000, Now: e.Clock.Now}
	e.Watcher = &pipeline.Watcher{Mgr: e.Mgr, Queue: SyncQueue{e}, NoTaskAfter: 10 * time.Minute, Now: e.Clock.Now}
	return e
}

// BindApprovalThread 는 이벤트 처리 Lambda(L4)의 승인 요청 결과를 흉내 낸다: 승인 요청 스레드를 정식 스레드로 등록한다.
// (실제 L5 는 Slack 메시지를 직접 읽어 확인한 뒤에만 쓴다. 여기서는 그 결과인 상태 변경만 만든다.)
func (e *Env) BindApprovalThread(key, id string) string {
	e.T.Helper()
	ts := "1800000000.000100"
	now := e.Clock.Now()
	_, err := e.Mgr.Mutate(e.Ctx, key, id, func(s *incident.State) bool {
		if s.Thread == nil {
			s.Thread = &incident.Thread{Owner: incident.OwnerApproval, Status: incident.ThreadPosted, Channel: "C0INCIDENT", TS: ts,
				ClaimedAt: incident.TS(now), PostedAt: incident.TS(now)}
		} else {
			ts = s.Thread.TS
		}
		s.Report = &incident.Report{Status: "bound", RequestID: "r-1", RequestedAt: incident.TS(now), Occurrence: s.ReopenCount,
			MessageTS: ts, BoundAt: incident.TS(now)}
		return true
	})
	if err != nil {
		e.T.Fatal(err)
	}
	return ts
}

// External 은 다른 구성 요소(L4·L5)의 상태 쓰기를 흉내 낸다(If-Match 갱신).
func (e *Env) External(key, id string, fn func(*incident.State)) {
	e.T.Helper()
	if _, err := e.Mgr.Mutate(e.Ctx, key, id, func(s *incident.State) bool { fn(s); return true }); err != nil {
		e.T.Fatal(err)
	}
}

// Sleeps 는 웹훅 재시도 대기 기록이다.
func (e *Env) Sleeps() []time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]time.Duration(nil), e.sleeps...)
}

// Apply 는 알림을 반영만 한다(작업 큐에 넣지 않는다 = 응답 뒤 프로세스가 죽은 상황).
func (e *Env) Apply(alerts ...incident.RawAlert) []incident.Event {
	e.T.Helper()
	ev, _, err := e.Mgr.Apply(e.Ctx, alerts)
	if err != nil {
		e.T.Fatalf("Apply: %v", err)
	}
	return ev
}

// Notify 는 알림을 반영하고 후속 작업을 동기로 실행한다.
func (e *Env) Notify(alerts ...incident.RawAlert) []incident.Event {
	e.T.Helper()
	ev := e.Apply(alerts...)
	for _, j := range pipeline.JobsFor(ev) {
		e.Pipeline.Run(e.Ctx, j.StateKey, j.IncidentID)
	}
	return ev
}

// Tick 은 감시 루프를 한 번 돈다.
func (e *Env) Tick() int {
	e.T.Helper()
	n, err := e.Watcher.Tick(e.Ctx)
	if err != nil {
		e.T.Fatalf("Tick: %v", err)
	}
	return n
}

// State 는 사건 상태다(없으면 nil).
func (e *Env) State(fc, workload string) *incident.State {
	e.T.Helper()
	st, _, err := e.Mgr.Load(e.Ctx, StateKey(fc, workload))
	if err != nil {
		e.T.Fatal(err)
	}
	return st
}

// OOMState 는 기본 사건 상태다.
func (e *Env) OOMState() *incident.State { return e.State("oom", "inference-worker") }

// JSON 은 저장된 객체를 map 으로 읽는다(없으면 nil).
func (e *Env) JSON(key string) map[string]any {
	e.T.Helper()
	o, err := e.Store.Get(e.Ctx, key)
	if err != nil || o == nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(o.Data, &m); err != nil {
		e.T.Fatal(err)
	}
	return m
}

// Raw 는 저장된 객체 원문이다.
func (e *Env) Raw(key string) string {
	o, _ := e.Store.Get(e.Ctx, key)
	if o == nil {
		return ""
	}
	return string(o.Data)
}

// Barrier 는 Memory.Hook 으로 경합을 강제한다: 조건에 맞는 처음 n 번의 작업은 n 개가 모두 도착할 때까지 기다린다.
// 쓰기(put)에 걸어야 "모두 읽은 뒤 동시에 쓰는" 상황이 보장된다. 읽기(get)에 걸면 한쪽이 먼저 읽고 써 버릴 수 있다.
func Barrier(n int, match func(op, key string) bool) func(op, key string) error {
	var mu sync.Mutex
	left := n
	arrived := make(chan struct{})
	count := 0
	return func(op, key string) error {
		if !match(op, key) {
			return nil
		}
		mu.Lock()
		if left == 0 {
			mu.Unlock()
			return nil
		}
		left--
		count++
		if count == n {
			close(arrived)
		}
		mu.Unlock()
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
		}
		return nil
	}
}
