package pipeline_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/evidence"
	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/pipeline"
	"github.com/Containerxox/IncidentOps/collector/internal/store"
	tk "github.com/Containerxox/IncidentOps/collector/internal/testkit"
)

const (
	actID  = "act-0123456789abcdef"
	recKey = "incidents/2026/12/INC-001/recovery/" + actID + ".json"
)

var errDown = fmt.Errorf("%w: test", store.ErrUnavailable)

// failRecords 는 사건 폴더의 복구 확인 기록 쓰기만 실패시킨다.
func failRecords(op, key string) error {
	if op == "put" && strings.Contains(key, "/recovery/") {
		return errDown
	}
	return nil
}

func resolve(e *tk.Env) {
	e.Clock.Advance(5 * time.Minute)
	e.Notify(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
	e.Tick()
}

// nextIncident 는 쿨다운이 지난 뒤 같은 장애의 새 사건을 만든다.
func nextIncident(e *tk.Env, starts string) *incident.State {
	e.Clock.Advance(40 * time.Minute)
	e.Notify(tk.OOM(tk.Starts(starts)))
	return e.OOMState()
}

func wantRecord(t *testing.T, e *tk.Env, status string, final bool) map[string]any {
	t.Helper()
	m := e.JSON(recKey)
	if m == nil || m["status"] != status || m["final"] != final || m["incident_id"] != "INC-001" || m["action_id"] != actID {
		t.Fatalf("복구 확인 기록 = %v", m)
	}
	return m
}

// 복구 확인 결과는 사건 폴더에 남고, 같은 장애의 새 사건이 생겨도 덮이지 않는다. Slack 에는 조치마다 한 번만 알린다.
func TestRecoveryRecordSurvivesNextIncident(t *testing.T) {
	r := &fakeRecovery{applied: true}
	e := recoveryEnv(t, "pod_delete", r)
	r.appliedAt = e.Clock.Now()
	e.External(oomKey, "INC-001", func(s *incident.State) {
		s.LastAction.PodUID = "uid-1"
		s.Extra = map[string]json.RawMessage{"approval_executor": json.RawMessage(`{"last":{"action_id":"` + actID + `","plan_id":"plan-1"}}`)}
	})
	resolve(e)
	e.Tick()
	e.Tick()
	m := wantRecord(t, e, "resolved", true)
	if m["task_id"] != "task-1" || m["plan_id"] != "plan-1" || m["pod_uid"] != "uid-1" || m["kind"] != "pod_delete" || m["applied_at"] == nil ||
		m["checked_at"] == nil || m["thread_ts"] != "1800000000.000100" || m["action_record"] != "actions/INC-001/"+actID+".json" {
		t.Fatal(m)
	}
	if notices(e, "복구 확인 완료") != 1 || notices(e, "근본 원인이 해결됐다는 뜻은") != 1 || !e.OOMState().RecoveryCheck.Recorded {
		t.Fatal(e.Slack.Posts())
	}
	before := e.Raw(recKey)
	st := nextIncident(e, "2026-12-19T03:40:00Z")
	e.Tick()
	if st.IncidentID != "INC-002" || st.RecoveryCheck != nil || len(st.UnsavedRecoveries) != 0 || e.Raw(recKey) != before {
		t.Fatal(st, e.Raw(recKey))
	}
}

// 확인 전·지속·확인 필요일 때는 "복구 확인 완료"를 쓰지 않는다.
func TestRecoveryNotConfirmedIsNotReportedAsRecovered(t *testing.T) {
	for name, r := range map[string]*fakeRecovery{
		"persist":     {applied: true, firing: []bool{true, true}},
		"unconfirmed": {applyErr: fmt.Errorf("%w: x", evidence.ErrUncertain)},
	} {
		t.Run(name, func(t *testing.T) {
			e := recoveryEnv(t, "pr_merge", r)
			r.appliedAt = e.Clock.Now()
			for range 4 {
				e.Tick()
				e.Clock.Advance(16 * time.Minute)
			}
			wantRecord(t, e, name, true)
			if notices(e, "복구 확인 완료") != 0 {
				t.Fatal(e.Slack.Posts())
			}
		})
	}
}

// 기록 저장만 실패하면 판정·알림은 그대로 진행되고, 다음 감시 루프가 기록만 다시 쓴다.
func TestRecoveryRecordRetriedByWatcher(t *testing.T) {
	r := &fakeRecovery{applied: true}
	e := recoveryEnv(t, "pod_delete", r)
	r.appliedAt = e.Clock.Now()
	e.Store.Hook = failRecords
	resolve(e)
	calls := r.calls
	if st := e.OOMState(); st.RecoveryCheck.Status != incident.RecoveryResolved || st.RecoveryCheck.Recorded || notices(e, "복구 확인 완료") != 1 {
		t.Fatal(st.RecoveryCheck)
	}
	e.Store.Hook = nil
	e.Tick()
	wantRecord(t, e, "resolved", true)
	if !e.OOMState().RecoveryCheck.Recorded || r.calls != calls || notices(e, "복구 확인 완료") != 1 {
		t.Fatal("기록만 다시 써야 한다", r.calls, calls)
	}
}

// 판정은 끝났는데 기록 저장만 실패한 상태에서 새 사건이 상태를 대체한다: 새 장애 대응은 그대로 진행되고, 이전 결과는 나중에 저장된다.
func TestUnsavedRecoveryIsCarriedWhenNewIncidentReplacesState(t *testing.T) {
	r := &fakeRecovery{applied: true}
	e := recoveryEnv(t, "pod_delete", r)
	r.appliedAt = e.Clock.Now()
	e.Store.Hook = failRecords
	resolve(e)
	st := nextIncident(e, "2026-12-19T03:40:00Z")
	if st.IncidentID != "INC-002" || st.Steps["investigation"] != incident.StepDone || len(e.Transport.Calls()) != 2 {
		t.Fatal("기록 저장 실패가 새 장애 대응을 막았다", st.Steps, len(e.Transport.Calls()))
	}
	e.Tick() // 여전히 실패: 새 사건 상태에 남아 있다
	if st = e.OOMState(); len(st.UnsavedRecoveries) != 1 || st.UnsavedRecoveries[0].Status != "resolved" || e.JSON(recKey) != nil {
		t.Fatal(st.UnsavedRecoveries)
	}
	// Collector 재시작(새 Watcher)이어도 S3 상태만 보고 이어서 저장한다
	e.Store.Hook = nil
	e.Watcher = &pipeline.Watcher{Mgr: e.Mgr, Queue: tk.SyncQueue{Env: e}, Now: e.Clock.Now}
	e.Tick()
	wantRecord(t, e, "resolved", true)
	if len(e.OOMState().UnsavedRecoveries) != 0 {
		t.Fatal("저장한 뒤에는 상태에서 지운다")
	}
}

// 확인이 끝나기 전에 새 사건으로 바뀌면 Final=false 로 남긴다(복구 성공이 아니다). 저장이 계속 실패해도 여러 사건의 기록을 잃지 않는다.
func TestUnfinishedAndChainedRecoveriesArePreserved(t *testing.T) {
	r := &fakeRecovery{applied: true, firing: []bool{true, true, true, true}}
	e := recoveryEnv(t, "pod_delete", r)
	r.appliedAt = e.Clock.Now()
	e.Tick() // applied
	e.Clock.Advance(5 * time.Minute)
	e.Apply(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
	e.Store.Hook = failRecords
	nextIncident(e, "2026-12-19T03:40:00Z")
	e.Clock.Advance(5 * time.Minute)
	e.Apply(tk.OOM(tk.Starts("2026-12-19T03:40:00Z"), tk.Resolved("2026-12-19T03:46:00Z")))
	st := nextIncident(e, "2026-12-19T04:30:00Z")
	if st.IncidentID != "INC-003" || len(st.UnsavedRecoveries) != 1 {
		t.Fatal(st.IncidentID, st.UnsavedRecoveries)
	}
	e.Store.Hook = nil
	e.Tick()
	wantRecord(t, e, "applied", false)
	if notices(e, "복구 확인 완료") != 0 {
		t.Fatal(e.Slack.Posts())
	}
}

// 같은 사건에서 새 조치가 실행되면 이전 조치의 확인 결과를 먼저 남긴다.
func TestRecoveryOfPreviousActionIsKeptWhenNewActionRuns(t *testing.T) {
	r := &fakeRecovery{applied: true}
	e := recoveryEnv(t, "pod_delete", r)
	r.appliedAt = e.Clock.Now()
	e.Tick()
	e.External(oomKey, "INC-001", func(s *incident.State) {
		s.LastAction = &incident.LastAction{ActionID: "act-second", Kind: "pr_merge", Status: "failed", ExecutedAt: incident.TS(e.Clock.Now())}
	})
	e.Tick()
	m := wantRecord(t, e, "applied", false)
	if m["kind"] != nil || m["occurrence"] != nil {
		t.Fatal("바뀐 조치의 정보로 채우면 안 된다", m)
	}
}

// 저장이 계속 실패하는 동안 새 조치의 확인이 시작돼도 이전 조치의 최종 결과를 잃지 않는다.
func TestUnsavedVerdictIsKeptWhenNewActionIsChecked(t *testing.T) {
	r := &fakeRecovery{applied: true}
	e := recoveryEnv(t, "pod_delete", r)
	r.appliedAt = e.Clock.Now()
	e.Store.Hook = failRecords
	resolve(e)
	e.External(oomKey, "INC-001", func(s *incident.State) {
		s.LastAction = &incident.LastAction{ActionID: "act-second", Kind: "pr_merge", Status: "executed", ExecutedAt: incident.TS(e.Clock.Now())}
	})
	e.Tick()
	if st := e.OOMState(); st.RecoveryCheck.ActionID != "act-second" || len(st.UnsavedRecoveries) != 1 {
		t.Fatal(st.RecoveryCheck, st.UnsavedRecoveries)
	}
	e.Store.Hook = nil
	e.Tick()
	wantRecord(t, e, "resolved", true)
	if e.JSON("incidents/2026/12/INC-001/recovery/act-second.json")["status"] != "resolved" {
		t.Fatal("새 조치의 기록도 따로 남아야 한다")
	}
}

// 강제 경합: 진행 중 값(Final=false)이 있는 기록을 두 Collector 가 서로 다른 최종 판정으로 동시에 갱신한다.
// 둘 다 읽은 뒤에만 쓰게 한다. 진 쪽은 If-Match 에서 실패하고 다시 읽어 먼저 저장된 판정을 남겨야 한다.
func TestTwoCollectorsFinalizingSameRecord(t *testing.T) {
	for i := range 20 {
		e := recoveryEnv(t, "pod_delete", &fakeRecovery{})
		first := snapshot(e, "applied")
		first.LastAction.ActionID = "act-second"
		e.Mgr.PersistRecovery(e.Ctx, oomKey, first)
		var mu sync.Mutex
		puts, gets := 0, 0
		create := tk.Barrier(2, func(string, string) bool { return true })
		update := tk.Barrier(2, func(string, string) bool { return true })
		e.Store.Hook = func(op, key string) error {
			if key != recKey {
				return nil
			}
			mu.Lock()
			if op == "get" {
				gets++
				mu.Unlock()
				return nil
			}
			puts++
			n := puts
			mu.Unlock()
			if n <= 2 {
				return create(op, key)
			}
			if n <= 4 {
				return update(op, key)
			}
			return nil
		}
		var wg sync.WaitGroup
		for _, status := range []string{"resolved", "persist"} {
			st := snapshot(e, status)
			wg.Add(1)
			go func() { defer wg.Done(); m := *e.Mgr; m.PersistRecovery(e.Ctx, oomKey, st) }()
		}
		wg.Wait()
		e.Store.Hook = nil
		if gets != 3 {
			t.Fatalf("#%d 진 쪽이 다시 읽어야 한다(조건부 쓰기 실패): gets=%d", i, gets)
		}
		if m := e.JSON(recKey); m["final"] != true {
			t.Fatal(m)
		}
	}
}

func snapshot(e *tk.Env, status string) *incident.State {
	st := e.OOMState()
	st.RecoveryCheck = &incident.RecoveryCheck{ActionID: actID, Status: status, CheckedAt: incident.TS(e.Clock.Now()), Detail: status}
	return st
}

// 강제 경합: 두 Collector 가 같은 기록 키에 동시에 쓴다. 두 첫 쓰기가 모두 도착한 뒤에만 진행한다.
func TestTwoCollectorsWritingRecordAtOnce(t *testing.T) {
	for _, c := range []struct{ a, b, want string }{
		{"resolved", "applied", "resolved"}, // 최종 판정은 진행 중인 값에 덮이지 않는다
		{"applied", "resolved", "resolved"}, // 진행 중인 값이 먼저 써도 최종 판정으로 바뀐다
		{"resolved", "persist", ""},         // 최종끼리는 먼저 저장된 쪽이 남는다
		{"unconfirmed", "unconfirmed", "unconfirmed"},
	} {
		for i := range 20 {
			e := recoveryEnv(t, "pod_delete", &fakeRecovery{})
			first := ""
			var mu sync.Mutex
			barrier := tk.Barrier(2, func(op, key string) bool { return op == "put" && key == recKey })
			e.Store.Hook = barrier
			var wg sync.WaitGroup
			for _, status := range []string{c.a, c.b} {
				st := snapshot(e, status)
				if status == "applied" { // 다른 조치로 바뀌어 더 확인하지 않는 경우
					st.LastAction.ActionID = "act-second"
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					m := *e.Mgr // Collector 두 개(같은 S3)
					m.PersistRecovery(e.Ctx, oomKey, st)
					mu.Lock()
					if first == "" {
						first = e.JSON(recKey)["status"].(string)
					}
					mu.Unlock()
				}()
			}
			wg.Wait()
			got := e.JSON(recKey)["status"]
			if c.want != "" && got != c.want || c.want == "" && got != first {
				t.Fatalf("%v #%d: %v (먼저 %v)", c, i, got, first)
			}
			e.Store.Hook = nil
			(e.Mgr).PersistRecovery(e.Ctx, oomKey, snapshot(e, "persist")) // 늦게 온 다른 값
			if again := e.JSON(recKey)["status"]; again != got {
				t.Fatal("최종 판정이 덮였다", got, again)
			}
		}
	}
}

// 강제 경합: 두 Collector 가 서로 다른 결론(해소 / 확인 필요)을 동시에 상태에 쓴다. 하나만 남고, 알림과 기록이 그 결론과 같다.
func TestTwoCollectorsReachingDifferentVerdicts(t *testing.T) {
	for i := range 20 {
		ra := &fakeRecovery{applied: true}
		e := recoveryEnv(t, "pod_delete", ra)
		ra.appliedAt = e.Clock.Now()
		e.Tick()
		e.Clock.Advance(5 * time.Minute)
		e.Notify(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
		wb := *e.Watcher
		wb.Recovery = &fakeRecovery{applied: true, err: errors.New("prometheus down")}
		e.Store.Hook = tk.Barrier(2, func(op, key string) bool { return op == "put" && key == oomKey })
		var wg sync.WaitGroup
		for _, w := range []*pipeline.Watcher{e.Watcher, &wb} {
			wg.Add(1)
			go func() { defer wg.Done(); _, _ = w.Tick(e.Ctx) }()
		}
		wg.Wait()
		e.Store.Hook = nil
		e.Tick()
		st := e.OOMState().RecoveryCheck
		ok, unc := notices(e, "복구 확인 완료"), notices(e, "복구 결과 확인 필요")
		if ok+unc != 1 || (st.Status == "resolved") != (ok == 1) || e.JSON(recKey)["status"] != st.Status {
			t.Fatalf("#%d 상태=%s 완료=%d 확인필요=%d 기록=%v", i, st.Status, ok, unc, e.JSON(recKey)["status"])
		}
	}
}

// 조회하는 사이에 재발하면 이전 상태로 내린 "복구 확인 완료"를 쓰지 않는다.
func TestReopenDuringCheckIsNotConfirmed(t *testing.T) {
	f := &fakeRecovery{applied: true}
	e := recoveryEnv(t, "pod_delete", f)
	f.appliedAt = e.Clock.Now()
	e.Tick()
	e.Clock.Advance(5 * time.Minute)
	e.Notify(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
	reopened := false
	e.Store.Hook = func(op, key string) error {
		if op == "put" && key == oomKey && !reopened {
			reopened = true
			e.Apply(tk.OOM(tk.Starts("2026-12-19T03:06:00Z"))) // 판정을 쓰기 직전에 재발
		}
		return nil
	}
	e.Tick()
	e.Store.Hook = nil
	e.Tick()
	st := e.OOMState()
	if st.ReopenCount != 1 || st.RecoveryCheck.Status != incident.RecoverySuperseded || notices(e, "복구 확인 완료") != 0 {
		t.Fatal(st.ReopenCount, st.RecoveryCheck, e.Slack.Posts())
	}
	wantRecord(t, e, "superseded", true)
}

// 해석할 수 없는 기존 기록과 잘못된 위치에는 쓰지 않는다. 사건 처리는 계속된다. 상세 문구는 마스킹한다.
func TestRecoveryRecordGuards(t *testing.T) {
	r := &fakeRecovery{applyErr: fmt.Errorf("%w: password=hunter2xx", evidence.ErrUncertain)}
	e := recoveryEnv(t, "pod_delete", r)
	if _, err := e.Store.Put(e.Ctx, recKey, []byte("not json"), store.Cond{}); err != nil {
		t.Fatal(err)
	}
	e.Tick()
	if e.Raw(recKey) != "not json" || e.OOMState().RecoveryCheck.Status != incident.RecoveryUnconfirmed || e.OOMState().RecoveryCheck.Recorded {
		t.Fatal(e.Raw(recKey))
	}
	e2 := recoveryEnv(t, "pod_delete", r)
	e2.Tick()
	if raw := e2.Raw(recKey); raw == "" || strings.Contains(raw, "hunter2xx") {
		t.Fatal(raw)
	}
	e3 := recoveryEnv(t, "pod_delete", r)
	e3.External(oomKey, "INC-001", func(s *incident.State) { s.LastAction.ActionID = "../../state/open/x" })
	e3.Tick()
	keys, _ := e3.Store.List(e3.Ctx, "incidents/")
	for _, k := range keys {
		if strings.Contains(k, "/recovery/") {
			t.Fatal(k)
		}
	}
}

// L5 가 상태에 남긴 api_calls 는 Collector 가 다시 써도 그대로다.
func TestApprovalExecutorAuditFieldsPreserved(t *testing.T) {
	r := &fakeRecovery{applied: true}
	e := recoveryEnv(t, "pod_delete", r)
	r.appliedAt = e.Clock.Now()
	ax := `{"last":{"action_id":"` + actID + `","api_calls":[{"http_status":200,"operation":"pod_delete"}],"result_code":"ok"}}`
	e.External(oomKey, "INC-001", func(s *incident.State) {
		s.Extra = map[string]json.RawMessage{"approval_executor": json.RawMessage(ax)}
	})
	resolve(e)
	if !strings.Contains(e.Raw(oomKey), ax) {
		t.Fatal(e.Raw(oomKey))
	}
}

// 저장 대기 목록에는 한도가 있다(상태 객체가 계속 커지지 않는다). 넘으면 오래된 것부터 버리고 로그에 남긴다.
func TestUnsavedRecoveriesAreBounded(t *testing.T) {
	r := &fakeRecovery{applied: true}
	e := recoveryEnv(t, "pod_delete", r)
	r.appliedAt = e.Clock.Now()
	e.Store.Hook = failRecords
	e.External(oomKey, "INC-001", func(s *incident.State) {
		for i := range 10 {
			id := fmt.Sprintf("old-%d", i)
			s.UnsavedRecoveries = append(s.UnsavedRecoveries, incident.RecoveryRecord{ActionID: id, Key: "incidents/x/recovery/" + id + ".json"})
		}
	})
	resolve(e)
	st := nextIncident(e, "2026-12-19T03:40:00Z")
	if u := st.UnsavedRecoveries; len(u) != 10 || u[0].ActionID != "old-1" || u[9].ActionID != actID {
		t.Fatal(u)
	}
}

// L5(Python)가 쓴 상태 파일을 Collector 가 읽고 다시 써도 내용이 같다(파일은 L5 시험이 만든다. 없으면 건너뛴다).
func TestL5WrittenStateRoundTrip(t *testing.T) {
	b, err := os.ReadFile(os.Getenv("L5_STATE"))
	if err != nil {
		t.Skip("L5_STATE 없음")
	}
	var st incident.State
	var want, got any
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(st)
	_ = json.Unmarshal(b, &want)
	_ = json.Unmarshal(out, &got)
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("왕복 결과가 다르다\n%s\n%s", b, out)
	}
}

// 기록 생성 단계의 마스킹만 따로 확인한다. 상태 쓰기(Redact)를 거치지 않은 가짜 민감정보를 직접 넣는다.
func TestRecoveryRecordMasksDetailByItself(t *testing.T) {
	secrets := map[string]string{ // 넣는 값 -> 남으면 안 되는 조각
		"password=hunter2xx":                           "hunter2xx",
		"xoxb-111-222-secretslack":                     "secretslack",
		"ghp_" + strings.Repeat("a1", 18):              "ghp_a1a1",
		"Authorization: Bearer abcdefghijklmnop":       "abcdefghijklmnop",
		"postgres://pg:dbpass77@db.internal:5432/pg":   "dbpass77",
		"arn:aws:iam::123456789012:role/x":             "123456789012",
		"https://hooks.slack.com/services/T0/B0/hookp": "hookp",
	}
	detail := "확인 근거 유지"
	for v := range secrets {
		detail += " " + v
	}
	check := func(t *testing.T, raw string) {
		t.Helper()
		if !strings.Contains(raw, "확인 근거 유지") {
			t.Fatal("기록이 없거나 상세 문구가 사라졌다", raw)
		}
		for _, needle := range secrets {
			if strings.Contains(raw, needle) {
				t.Errorf("%q 가 기록에 남았다", needle)
			}
		}
	}
	t.Run("사건 폴더 기록", func(t *testing.T) {
		e := recoveryEnv(t, "pod_delete", &fakeRecovery{})
		st := snapshot(e, incident.RecoveryUnconfirmed)
		st.RecoveryCheck.Detail = detail // 메모리의 상태: S3 에 쓴 적이 없어 가려지지 않았다
		e.Mgr.PersistRecovery(e.Ctx, oomKey, st)
		check(t, e.Raw(recKey))
	})
	t.Run("새 사건 상태로 옮긴 기록", func(t *testing.T) {
		e := recoveryEnv(t, "pod_delete", &fakeRecovery{})
		e.Clock.Advance(5 * time.Minute)
		e.Apply(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
		st := e.OOMState()
		st.RecoveryCheck = &incident.RecoveryCheck{ActionID: actID, Status: incident.RecoveryUnconfirmed, Detail: detail}
		b, _ := json.Marshal(st) // Redact 를 거치지 않고 저장소에 직접 넣는다
		if _, err := e.Store.Put(e.Ctx, oomKey, b, store.Cond{}); err != nil {
			t.Fatal(err)
		}
		e.Store.Hook = failRecords
		if st := nextIncident(e, "2026-12-19T03:40:00Z"); st.IncidentID != "INC-002" || len(st.UnsavedRecoveries) != 1 {
			t.Fatal(st.IncidentID, st.UnsavedRecoveries)
		}
		check(t, e.Raw(oomKey))
	})
}
