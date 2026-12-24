package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/evidence"
	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/opsagent"
	tk "github.com/Containerxox/IncidentOps/collector/internal/testkit"
)

// 2026-12-19 개정 시험: 최초 Slack 보고를 Kiro 로 옮김, 자동화 예외 스레드, 시간 초과 감시, 복구 후 확인, 다른 구성 요소 필드 보존.

// 정상 사건 전체(생성 -> 증거 -> 요약 -> 웹훅 -> 반복 -> 해소)에서 Collector 는 Slack 에 아무것도 게시하지 않는다.
func TestNormalIncidentPostsNothingToSlack(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	e.External(oomKey, "INC-001", func(s *incident.State) { // L4: 조사 매칭·진행 기록(조사 미시작 알림이 생기지 않게)
		id, m := "task-1", "body"
		s.TaskID, s.MatchMethod = &id, &m
		s.InvestigationEvent = &incident.InvestigationEvent{Status: "completed", TaskID: id, At: incident.TS(e.Clock.Now())}
	})
	e.Clock.Advance(5 * time.Minute)
	e.Notify(tk.OOM())
	e.Notify(tk.OOM(tk.Resolved("2026-12-19T03:06:00Z")))
	e.Tick()
	st := e.OOMState()
	if len(e.Slack.Posts()) != 0 || st.Thread != nil {
		t.Fatal("정상 사건은 승인 요청 전에 Slack 게시가 없어야 한다", e.Slack.Posts())
	}
	if len(st.PendingNotices) != 1 || st.PendingNotices[0].Kind != "resolved" || st.HasPendingWork() {
		t.Fatal("해소 알림은 정식 스레드를 기다린다(감시 루프가 헛돌지 않는다)", st.PendingNotices)
	}
	if e.Tick() != 0 {
		t.Fatal("다시 넣을 작업이 없다")
	}
}

// 승인 요청가 정식 스레드로 등록되면(L5 register_report) 기다리던 해소 알림이 그 스레드에 한 번 게시된다.
func TestResolvedNoticeWaitsForApprovalThread(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	e.Notify(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
	ts := e.BindApprovalThread(oomKey, "INC-001")
	e.Tick()
	e.Tick()
	p := e.Slack.Posts()
	if len(p) != 1 || p[0].ThreadTS != ts || !strings.Contains(p[0].Text, "[해소]") || e.Slack.Roots() != 0 {
		t.Fatal(p)
	}
	if st := e.OOMState(); st.Thread.Owner != incident.OwnerApproval || st.Thread.TS != ts {
		t.Fatal("Collector 가 승인 스레드를 바꾸지 않는다", st.Thread)
	}
}

// 예외가 여럿 동시에 생기고 작업자 둘이 동시에 처리해도(쓰기 직전 강제 경합) 예외 루트는 1개다.
func TestExceptionCreatesSingleThread(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM())
	e.External(oomKey, "INC-001", func(s *incident.State) {
		for _, st := range incident.Steps {
			s.Steps[st] = incident.StepDone
		}
		s.AddNotice(incident.Notice{ID: "approval_request_failed", Kind: "approval_request_failed"})
		s.AddNotice(incident.Notice{ID: "ops_failed", Kind: "ops_failed"})
	})
	e.Store.Hook = tk.Barrier(2, func(op, key string) bool { return op == "put" && key == oomKey })
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); e.Pipeline.Run(e.Ctx, oomKey, "INC-001") }()
	}
	wg.Wait()
	e.Store.Hook = nil
	e.Tick()
	if e.Slack.Roots() != 1 {
		t.Fatal("예외 루트는 1개", e.Slack.Posts())
	}
	st := e.OOMState()
	if st.Thread == nil || st.Thread.Owner != incident.OwnerCollector || st.Thread.Status != incident.ThreadPosted || len(st.PendingNotices) != 0 {
		t.Fatal(st.Thread, st.PendingNotices)
	}
	if notices(e, "복구 승인 요청 실패") != 1 || notices(e, "DevOps Agent 조사 실패") != 1 {
		t.Fatal("두 예외가 한 번씩", e.Slack.Posts())
	}
}

// 같은 답글을 두 작업자가 동시에 게시하지 않는다(알림별 선점 claimed_at).
// 첫 작업자가 게시하는 도중(Slack 응답 전)에 두 번째 작업자가 같은 알림을 읽어도, 선점이 있으므로 건너뛴다.
func TestNoticeReplyClaimPreventsDuplicate(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM())
	ts := e.BindApprovalThread(oomKey, "INC-001")
	e.External(oomKey, "INC-001", func(s *incident.State) {
		for _, st := range incident.Steps {
			s.Steps[st] = incident.StepDone
		}
		s.AddNotice(incident.Notice{ID: "approval_request_failed", Kind: "approval_request_failed"})
	})
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	e.Slack.Before = func(string, string) {
		first := false
		once.Do(func() { first = true })
		if first {
			close(entered)
			<-release
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); e.Pipeline.Run(e.Ctx, oomKey, "INC-001") }()
	<-entered
	e.Pipeline.Run(e.Ctx, oomKey, "INC-001") // 두 번째 작업자: 첫 게시가 끝나기 전에 같은 알림을 본다
	close(release)
	<-done
	e.Slack.Before = nil
	e.Tick()
	if n := notices(e, "복구 승인 요청 실패"); n != 1 {
		t.Fatal("답글은 1번만", n, e.Slack.Posts())
	}
	for _, p := range e.Slack.Posts() {
		if p.ThreadTS != ts {
			t.Fatal("승인 정식 스레드의 답글이어야 한다", p)
		}
	}
	if st := e.OOMState(); len(st.PendingNotices) != 0 {
		t.Fatal(st.PendingNotices)
	}
}

// 다른 구성 요소(L4·L5)가 pending_notices 에 추가한 예외도 Collector 가 루트를 만들어 게시한다. 모르는 종류도 잃지 않는다.
func TestExceptionKinds(t *testing.T) {
	cases := map[string]string{
		"ops_failed":              "DevOps Agent 조사 실패",
		"ops_timed_out":           "DevOps Agent 조사 시간 초과",
		"ops_cancelled":           "DevOps Agent 조사 취소",
		"approval_request_failed": "복구 승인 요청 실패",
		"ops_linked":              "DevOps Agent 조사 연결됨",
		"ops_skipped":             "DevOps Agent 조사 건너뜀",
		"ops_summary_unavailable": "DevOps Agent 조사 요약 확인 불가",
		"ops_occurrence_mismatch": "조사 결과가 현재 발생과 맞지 않음",
		"ops_match_conflict":      "조사와 사건의 연결 불확실",
		"future_kind":             "분류되지 않은 자동화 예외",
	}
	for kind, text := range cases {
		t.Run(kind, func(t *testing.T) {
			e := tk.NewEnv(t)
			e.Notify(tk.OOM())
			e.External(oomKey, "INC-001", func(s *incident.State) {
				id := "t"
				s.TaskID = &id
				s.AddNotice(incident.Notice{ID: kind, Kind: kind, Detail: "token=leak1"})
			})
			e.Tick()
			p := e.Slack.Posts()
			if len(p) != 1 || p[0].ThreadTS != "" || !strings.Contains(p[0].Text, "[자동화 예외 · ") || !strings.Contains(p[0].Text, text) ||
				!strings.Contains(p[0].Text, "s3://incidentops-evidence-yh/incidents/2026/12/INC-001/") || !strings.Contains(p[0].Text, "정식 스레드") {
				t.Fatal(p)
			}
			if strings.Contains(p[0].Text, "leak1") {
				t.Fatal("상세도 마스킹한다")
			}
		})
	}
}

// 승인 요청가 먼저 정식 스레드가 되면 이후 예외는 그 스레드의 답글이다(새 루트 없음).
func TestExceptionAfterApprovalThreadIsReply(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	ts := e.BindApprovalThread(oomKey, "INC-001")
	e.External(oomKey, "INC-001", func(s *incident.State) {
		s.AddNotice(incident.Notice{ID: "approval_request_failed", Kind: "approval_request_failed"})
	})
	e.Tick()
	p := e.Slack.Posts()
	if len(p) != 1 || p[0].ThreadTS != ts || e.Slack.Roots() != 0 {
		t.Fatal(p)
	}
}

// 예외 루트를 게시하던 작업자가 죽었다(선점만 남음): 선점 만료 전에는 기다리고, 만료 뒤 넘겨받아 한 번 게시한다.
func TestStaleThreadClaimTakenOver(t *testing.T) {
	e := tk.NewEnv(t)
	e.Transport.Responses = []any{503}
	e.Apply(tk.OOM())
	e.External(oomKey, "INC-001", func(s *incident.State) {
		s.Thread = &incident.Thread{Owner: incident.OwnerCollector, Status: incident.ThreadClaimed, ClaimedAt: incident.TS(e.Clock.Now())}
	})
	e.Tick()
	if e.Slack.Roots() != 0 || len(e.OOMState().PendingNotices) != 1 {
		t.Fatal("다른 작업자가 게시 중일 수 있다", e.Slack.Posts())
	}
	e.Clock.Advance(6 * time.Minute)
	e.Tick()
	e.Tick()
	if e.Slack.Roots() != 1 || e.OOMState().ThreadTS() == "" {
		t.Fatal(e.Slack.Posts())
	}
}

// 조사 결과 대기 시간 초과: 경계 직전에는 없고, 직후 1번, 다시 감시해도 1번. 끝난 이벤트면 보고하지 않는다.
func TestInvestigationTimeout(t *testing.T) {
	e := tk.NewEnv(t)
	e.Watcher.InvestigationTimeout = 60 * time.Minute
	e.Notify(tk.OOM())
	e.External(oomKey, "INC-001", func(s *incident.State) {
		id := "task-1"
		s.TaskID = &id
		s.InvestigationEvent = &incident.InvestigationEvent{Status: "created", TaskID: id, At: incident.TS(e.Clock.Now())}
	})
	e.Clock.Advance(60 * time.Minute)
	e.Tick()
	if notices(e, "조사 결과 대기 시간 초과") != 0 {
		t.Fatal("경계 직전")
	}
	e.Clock.Advance(time.Minute)
	e.Tick()
	e.Clock.Advance(10 * time.Minute)
	e.Tick()
	if notices(e, "조사 결과 대기 시간 초과") != 1 || !strings.Contains(e.Slack.Posts()[0].Text, "마지막 이벤트 created") {
		t.Fatal(e.Slack.Posts())
	}

	e2 := tk.NewEnv(t)
	e2.Notify(tk.OOM())
	e2.External(oomKey, "INC-001", func(s *incident.State) {
		id := "task-1"
		s.TaskID = &id
		s.InvestigationEvent = &incident.InvestigationEvent{Status: "completed", TaskID: id, At: incident.TS(e2.Clock.Now())}
	})
	e2.Clock.Advance(3 * time.Hour)
	e2.Tick()
	if len(e2.Slack.Posts()) != 0 {
		t.Fatal("끝난 조사는 기다리지 않는다", e2.Slack.Posts())
	}
}

// 승인 요청 대기 시간 초과(30분): 요청(L4) 뒤 등록(L5)이 없으면 1번. 등록되면 보고하지 않는다.
func TestReportTimeout(t *testing.T) {
	e := tk.NewEnv(t)
	e.Watcher.ReportTimeout = 30 * time.Minute
	e.Notify(tk.OOM())
	e.External(oomKey, "INC-001", func(s *incident.State) {
		id := "task-1"
		s.TaskID = &id
		s.InvestigationEvent = &incident.InvestigationEvent{Status: "completed", TaskID: id, At: incident.TS(e.Clock.Now())}
		s.Report = &incident.Report{Status: "requested", RequestID: "req-1", RequestedAt: incident.TS(e.Clock.Now())}
	})
	e.Clock.Advance(30 * time.Minute)
	e.Tick()
	if len(e.Slack.Posts()) != 0 {
		t.Fatal("경계 직전")
	}
	e.Clock.Advance(time.Minute)
	e.Tick()
	e.Clock.Advance(30 * time.Minute)
	e.Tick()
	if notices(e, "복구 승인 요청 미완료") != 1 || e.Slack.Roots() != 1 {
		t.Fatal(e.Slack.Posts())
	}

	e2 := tk.NewEnv(t)
	e2.Notify(tk.OOM())
	e2.External(oomKey, "INC-001", func(s *incident.State) {
		id := "task-1"
		s.TaskID = &id
		s.Report = &incident.Report{Status: "requested", RequestID: "req-1", RequestedAt: incident.TS(e2.Clock.Now())}
	})
	e2.Clock.Advance(10 * time.Minute)
	e2.BindApprovalThread(oomKey, "INC-001")
	e2.Clock.Advance(time.Hour)
	e2.Tick()
	if len(e2.Slack.Posts()) != 0 {
		t.Fatal("등록된 보고서는 시간 초과가 아니다", e2.Slack.Posts())
	}
}

// fakeRecovery 는 복구 후 확인용 가짜 조회다.
type fakeRecovery struct {
	mu        sync.Mutex
	applied   bool
	appliedAt time.Time
	firing    []bool // 차례대로 답한다
	err       error
	applyErr  error
	calls     int
}

func (f *fakeRecovery) Applied(context.Context, *incident.State) (bool, time.Time, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applied, f.appliedAt, "롤링 업데이트 진행 중", f.applyErr
}

func (f *fakeRecovery) Firing(context.Context, *incident.State) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return false, f.err
	}
	if len(f.firing) == 0 {
		return false, nil
	}
	v := f.firing[0]
	f.firing = f.firing[1:]
	return v, nil
}

func recoveryEnv(t *testing.T, kind string, r *fakeRecovery) *tk.Env {
	e := tk.NewEnv(t)
	e.Watcher.Recovery, e.Watcher.RecoveryCheckAfter, e.Watcher.ApplyDeadline = r, 15*time.Minute, 30*time.Minute
	e.Notify(tk.OOM())
	e.BindApprovalThread(oomKey, "INC-001")
	e.External(oomKey, "INC-001", func(s *incident.State) {
		id := "task-1"
		s.TaskID = &id
		s.InvestigationEvent = &incident.InvestigationEvent{Status: "completed", TaskID: id, At: incident.TS(e.Clock.Now())}
		s.LastAction = &incident.LastAction{ActionID: "act-0123456789abcdef", Kind: kind, Status: "executed", ExecutedAt: incident.TS(e.Clock.Now()),
			MergeSHA: "m1", ArgoApp: "parking-guardian"}
	})
	return e
}

// 적용 후 15분: 첫 확인에서 알림 조건이 남아도 바로 실패로 보지 않고, 30분에 다시 남아 있으면 "지속 의심" 1번.
func TestRecoveryPersistNeedsTwoChecks(t *testing.T) {
	r := &fakeRecovery{applied: true, firing: []bool{true, true}}
	e := recoveryEnv(t, "pod_delete", r)
	r.appliedAt = e.Clock.Now()
	e.Tick()
	e.Clock.Advance(14 * time.Minute)
	e.Tick()
	if r.calls != 0 {
		t.Fatal("15분 전에는 보지 않는다")
	}
	e.Clock.Advance(2 * time.Minute)
	e.Tick()
	if st := e.OOMState(); st.RecoveryCheck.Status != incident.RecoveryStillFiring || notices(e, "복구 후 장애 지속") != 0 {
		t.Fatal(st.RecoveryCheck)
	}
	e.Clock.Advance(15 * time.Minute)
	e.Tick()
	e.Clock.Advance(15 * time.Minute)
	e.Tick()
	if st := e.OOMState(); st.RecoveryCheck.Status != incident.RecoveryPersist || notices(e, "복구 후 장애 지속 의심") != 1 || r.calls != 2 {
		t.Fatal(st.RecoveryCheck, r.calls, e.Slack.Posts())
	}
}

// 알림 조건은 풀렸지만 resolved 가 오지 않으면 실패가 아니라 "확인 필요". 해소를 확인하면 '복구 확인 완료'만 한 번 보고한다.
func TestRecoveryClearedThenUnconfirmedOrResolved(t *testing.T) {
	r := &fakeRecovery{applied: true, firing: []bool{false}}
	e := recoveryEnv(t, "pod_delete", r)
	r.appliedAt = e.Clock.Now()
	e.Tick()
	e.Clock.Advance(16 * time.Minute)
	e.Tick()
	if e.OOMState().RecoveryCheck.Status != incident.RecoveryCleared {
		t.Fatal(e.OOMState().RecoveryCheck)
	}
	e.Clock.Advance(16 * time.Minute)
	e.Tick()
	if st := e.OOMState(); st.RecoveryCheck.Status != incident.RecoveryUnconfirmed || notices(e, "복구 결과 확인 필요") != 1 || notices(e, "장애 지속") != 0 {
		t.Fatal(st.RecoveryCheck, e.Slack.Posts())
	}

	r2 := &fakeRecovery{applied: true, firing: []bool{false}}
	e2 := recoveryEnv(t, "pod_delete", r2)
	r2.appliedAt = e2.Clock.Now()
	e2.Tick()
	e2.Clock.Advance(16 * time.Minute)
	e2.Tick()
	e2.Notify(tk.OOM(tk.Resolved("2026-12-19T03:15:00Z")))
	e2.Clock.Advance(30 * time.Minute)
	e2.Tick()
	if st := e2.OOMState(); st.RecoveryCheck.Status != incident.RecoveryResolved || notices(e2, "복구") != 1 || notices(e2, "복구 확인 완료") != 1 {
		t.Fatal(st.RecoveryCheck, e2.Slack.Posts())
	}
}

// PR 병합 뒤 Argo 동기화·롤링 업데이트가 확인되지 않으면 기다리다가, 한도(30분)를 넘으면 "확인 필요"(실패로 단정하지 않음).
func TestRecoveryApplyDeadline(t *testing.T) {
	r := &fakeRecovery{applied: false}
	e := recoveryEnv(t, "pr_merge", r)
	e.Clock.Advance(29 * time.Minute)
	e.Tick()
	if e.OOMState().RecoveryCheck != nil || r.calls != 0 {
		t.Fatal("적용 전에는 알림 상태를 보지 않는다")
	}
	e.Clock.Advance(2 * time.Minute)
	e.Tick()
	e.Tick()
	st := e.OOMState()
	if st.RecoveryCheck.Status != incident.RecoveryUnconfirmed || notices(e, "조치가 적용됐는지 확인하지 못했습니다. (상세: 롤링 업데이트 진행 중)") != 1 {
		t.Fatal(st.RecoveryCheck, e.Slack.Posts())
	}
}

// 알림 상태 조회가 실패하면 "확인 필요". 실행 뒤 재발했으면(occurrence 불일치) 이전 복구 결과로 판단하지 않는다.
func TestRecoveryQueryErrorAndSuperseded(t *testing.T) {
	r := &fakeRecovery{applied: true, err: errors.New("prometheus down password=pq1")}
	e := recoveryEnv(t, "pod_delete", r)
	r.appliedAt = e.Clock.Now()
	e.Tick()
	e.Clock.Advance(16 * time.Minute)
	e.Tick()
	e.Tick()
	if notices(e, "알림 상태를 조회하지 못했습니다") != 1 || notices(e, "pq1") != 0 {
		t.Fatal(e.Slack.Posts())
	}

	r2 := &fakeRecovery{applied: true, firing: []bool{true, true}}
	e2 := recoveryEnv(t, "pod_delete", r2)
	e2.External(oomKey, "INC-001", func(s *incident.State) { s.ReopenCount = 1 })
	e2.Clock.Advance(time.Hour)
	e2.Tick()
	if st := e2.OOMState(); st.RecoveryCheck.Status != incident.RecoverySuperseded || r2.calls != 0 || notices(e2, "복구") != 0 {
		t.Fatal(st.RecoveryCheck)
	}
}

// Collector 가 상태를 갱신해도 L4·L5 가 쓴 필드와 모르는 필드가 그대로 남는다.
func TestExternalWritersPreserved(t *testing.T) {
	e := tk.NewEnv(t)
	e.Notify(tk.OOM())
	e.BindApprovalThread(oomKey, "INC-001")
	e.External(oomKey, "INC-001", func(s *incident.State) {
		id := "task-1"
		s.TaskID = &id
		s.InvestigationEvent = &incident.InvestigationEvent{Status: "completed", TaskID: id, At: incident.TS(e.Clock.Now())}
		s.PendingAction = &incident.PendingAction{ActionID: "act-1", Kind: "pod_delete", MessageTS: "1800000000.000200", Occurrence: 0,
			Target: map[string]string{"pod": "inference-worker-7d9f-abc", "uid": "u-1"}}
		s.Extra = map[string]json.RawMessage{"l5_consumed_approvals": json.RawMessage(`["1800000000.000300"]`)}
	})
	e.Clock.Advance(15 * time.Minute)
	e.Notify(tk.OOM())                                    // updated
	e.Notify(tk.OOM(tk.Resolved("2026-12-19T03:16:00Z"))) // resolved + 알림 게시
	e.Tick()
	raw := e.Raw(oomKey)
	for _, s := range []string{`"owner":"approval"`, `"request_id":"r-1"`, `"status":"completed"`, `"action_id":"act-1"`, `"uid":"u-1"`, `"l5_consumed_approvals":["1800000000.000300"]`} {
		if !strings.Contains(raw, s) {
			t.Fatalf("%s 가 사라졌다: %s", s, raw)
		}
	}
	if e.OOMState().Status != "resolved" || notices(e, "[해소]") != 1 {
		t.Fatal(e.Slack.Posts())
	}
}

// CloudWatch(RDS·SQS)는 Collector 가 수집하지 않고, 설정된 리소스 이름만 Ops Agent 조사 요청에 힌트로 넣는다.
func TestAWSResourceHintsInDescription(t *testing.T) {
	e := tk.NewEnv(t)
	e.Pipeline.AWSHints = "RDS pg-dev-db, SQS pg-dev-jobs.fifo / DLQ pg-dev-jobs-dlq.fifo"
	e.Notify(tk.OOM())
	var p opsagent.Payload
	_ = json.Unmarshal(e.Transport.Calls()[0].Body, &p)
	if !strings.Contains(p.Description, "read-only CloudWatch") || !strings.Contains(p.Description, "pg-dev-db") {
		t.Fatal(p.Description)
	}
	e2 := tk.NewEnv(t)
	e2.Notify(tk.OOM())
	_ = json.Unmarshal(e2.Transport.Calls()[0].Body, &p)
	if strings.Contains(p.Description, "CloudWatch") {
		t.Fatal("설정이 없으면 넣지 않는다")
	}
}

// 적용을 판단할 수 없으면(예: merge SHA 뒤 다른 커밋 배포) 마감을 기다리지 않고 바로 "확인 필요". 적용 완료로 단정하지 않는다.
func TestRecoveryUncertainApplyReportedImmediately(t *testing.T) {
	r := &fakeRecovery{applyErr: fmt.Errorf("%w: merge SHA 배포 뒤 다른 Revision m2 가 배포됨", evidence.ErrUncertain)}
	e := recoveryEnv(t, "pr_merge", r)
	e.Tick()
	e.Tick()
	st := e.OOMState()
	if st.RecoveryCheck == nil || st.RecoveryCheck.Status != incident.RecoveryUnconfirmed || st.RecoveryCheck.AppliedAt.IsZero() == false ||
		notices(e, "조치가 적용됐는지 확인하지 못했습니다") != 1 || notices(e, "다른 Revision m2") != 1 || r.calls != 0 {
		t.Fatal(st.RecoveryCheck, r.calls, e.Slack.Posts())
	}
}

// 일시적인 조회 실패는 마감까지 기다린 뒤 "확인 필요"(바로 보고하지 않는다).
func TestRecoveryTransientApplyErrorWaitsForDeadline(t *testing.T) {
	r := &fakeRecovery{applyErr: errors.New("argocd timeout")}
	e := recoveryEnv(t, "pr_merge", r)
	e.Tick()
	if e.OOMState().RecoveryCheck != nil || len(e.Slack.Posts()) != 0 {
		t.Fatal("마감 전에는 보고하지 않는다", e.Slack.Posts())
	}
	e.Clock.Advance(31 * time.Minute)
	e.Tick()
	e.Tick()
	if notices(e, "적용 여부 조회 실패: argocd timeout") != 1 {
		t.Fatal(e.Slack.Posts())
	}
}

// resolved 를 받아도 적용(새 Pod Ready, Argo 동기화·롤링 완료)을 확인하기 전에는 정상 복구로 기록하지 않는다.
func TestRecoveryResolvedBeforeApplyIsNotRecovered(t *testing.T) {
	r := &fakeRecovery{applied: false}
	e := recoveryEnv(t, "pod_delete", r)
	e.Clock.Advance(5 * time.Minute)
	e.Notify(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
	e.Tick()
	if st := e.OOMState(); st.Status != "resolved" || (st.RecoveryCheck != nil && st.RecoveryCheck.Status == incident.RecoveryResolved) || r.calls != 0 {
		t.Fatal("적용 확인 전 resolved 는 복구 완료가 아니다", st.Status, st.RecoveryCheck)
	}
	e.Clock.Advance(26 * time.Minute)
	e.Tick()
	e.Tick()
	st := e.OOMState()
	if st.RecoveryCheck.Status != incident.RecoveryUnconfirmed || notices(e, "resolved 를 받았지만 롤링 업데이트 진행 중") != 1 {
		t.Fatal(st.RecoveryCheck, e.Slack.Posts())
	}
}

// resolved 와 적용 확인 뒤에도 Prometheus 를 확인할 수 없으면 "확인 필요". 다시 firing 이면 기다리고, 거짓을 확인한 뒤에만 정상 복구.
func TestRecoveryResolvedNeedsPrometheusConfirmation(t *testing.T) {
	r := &fakeRecovery{applied: true, err: fmt.Errorf("%w: IncidentOps 규칙 평가 지표 없음", evidence.ErrUncertain)}
	e := recoveryEnv(t, "pod_delete", r)
	r.appliedAt = e.Clock.Now()
	e.Tick()
	e.Clock.Advance(5 * time.Minute)
	e.Notify(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
	e.Tick()
	e.Tick()
	if st := e.OOMState(); st.RecoveryCheck.Status != incident.RecoveryUnconfirmed || notices(e, "Prometheus에서 알림 상태를 확인하지 못했습니다") != 1 {
		t.Fatal(st.RecoveryCheck, e.Slack.Posts())
	}

	r2 := &fakeRecovery{applied: true, firing: []bool{true, false}}
	e2 := recoveryEnv(t, "pod_delete", r2)
	r2.appliedAt = e2.Clock.Now()
	e2.Tick()
	e2.Clock.Advance(5 * time.Minute)
	e2.Notify(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
	e2.Tick()
	if st := e2.OOMState(); st.RecoveryCheck.Status == incident.RecoveryResolved {
		t.Fatal("조건이 아직 참이면 정상 복구가 아니다")
	}
	e2.Clock.Advance(time.Minute)
	e2.Tick()
	if st := e2.OOMState(); st.RecoveryCheck.Status != incident.RecoveryResolved || notices(e2, "복구") != 1 || notices(e2, "복구 확인 완료") != 1 || r2.calls != 2 {
		t.Fatal(st.RecoveryCheck, r2.calls, e2.Slack.Posts())
	}
}
