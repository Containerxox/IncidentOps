package incident_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/store"
	tk "github.com/Containerxox/IncidentOps/collector/internal/testkit"
)

var base = map[string]string{"incidentops": "true", "environment": "dev", "cluster": "pg-dev", "namespace": "parking-guardian",
	"workload": "inference-worker", "fault_class": "oom"}

func with(kv ...string) map[string]string {
	m := map[string]string{}
	for k, v := range base {
		m[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "<del>" {
			delete(m, kv[i])
		} else {
			m[kv[i]] = kv[i+1]
		}
	}
	return m
}

func TestKeyPath(t *testing.T) {
	k, err := incident.KeyFromLabels(base, "dev", "pg-dev")
	if err != nil || k.Path() != "dev/pg-dev/parking-guardian/inference-worker/oom" ||
		k.StateKey() != "state/open/dev/pg-dev/parking-guardian/inference-worker/oom.json" {
		t.Fatal(k, err)
	}
	if k, err := incident.KeyFromLabels(with("environment", "<del>", "cluster", "<del>"), "dev", "pg-dev"); err != nil || k.Environment != "dev" {
		t.Fatal("외부 라벨이 없으면 설정값을 쓴다", err)
	}
	node := with("namespace", "cluster", "workload", "ip-10-0-1-23.ap-northeast-2.compute.internal", "fault_class", "node-not-ready")
	if k, err := incident.KeyFromLabels(node, "dev", "pg-dev"); err != nil || !strings.HasPrefix(k.Workload, "ip-10-0-1-23") {
		t.Fatal("점이 있는 노드 이름", err)
	}
}

func TestKeyRejected(t *testing.T) {
	for _, l := range []map[string]string{
		with("incidentops", "false"),         // IncidentOps 알림이 아님
		with("environment", "prod"),          // 다른 환경
		with("fault_class", "unknown"),       // 정의되지 않은 장애 종류(새 유형을 받지 않는다)
		with("workload", "../state/counter"), // 경로 조작
		with("workload", "Inference_Worker"), // 대문자·밑줄
		with("namespace", ""),                // 빈 값
		with("workload", "a..b"),             // '..'
	} {
		var re *incident.RejectedError
		if _, err := incident.KeyFromLabels(l, "dev", "pg-dev"); !errors.As(err, &re) {
			t.Errorf("거부해야 한다: %v (%v)", l, err)
		}
	}
}

func TestParseTime(t *testing.T) {
	if got := incident.ParseTime("2026-12-19T03:00:00.123456789Z"); got.Nanosecond() != 123456789 {
		t.Fatal("나노초", got)
	}
	if !incident.ParseTime("0001-01-01T00:00:00Z").IsZero() || !incident.ParseTime("garbage").IsZero() || !incident.ParseTime("").IsZero() {
		t.Fatal("0001-01-01·형식 오류·빈 값은 0 시각")
	}
	if incident.ISO(time.Date(2026, 12, 19, 12, 0, 0, 5e6, time.FixedZone("KST", 9*3600))) != "2026-12-19T03:00:00.005Z" {
		t.Fatal("UTC 밀리초 Z")
	}
}

func TestSameFaultRepeatedCreatesOneIncident(t *testing.T) {
	e := tk.NewEnv(t)
	e1 := e.Apply(tk.OOM())
	e.Clock.Advance(15 * time.Minute) // repeat_interval
	e2 := e.Apply(tk.OOM())
	e.Apply(tk.OOM()) // 응답 유실 후 재전송
	if len(e1) != 1 || e1[0].Kind != incident.KindCreated || len(e2) != 1 || e2[0].Kind != incident.KindUpdated ||
		e1[0].IncidentID != "INC-001" || e2[0].IncidentID != "INC-001" {
		t.Fatal(e1, e2)
	}
	if c := e.JSON(incident.CounterKey); c["next"] != 2.0 {
		t.Fatal("번호는 하나만 썼다", c)
	}
}

func TestDifferentFaultsCreateSeparateIncidents(t *testing.T) {
	e := tk.NewEnv(t)
	ev := e.Apply(tk.OOM(), tk.Alert("image-pull", "backend"))
	if len(ev) != 2 || ev[0].IncidentID == ev[1].IncidentID {
		t.Fatal(ev)
	}
	ev = e.Apply(tk.Alert("crash", "inference-worker")) // 같은 워크로드라도 fault_class 가 다르면 다른 사건
	if ev[0].Kind != incident.KindCreated || ev[0].IncidentID != "INC-003" {
		t.Fatal(ev)
	}
}

func TestResolveRequiresAllFingerprints(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM(tk.FP("a")), tk.OOM(tk.FP("b")))
	ev := e.Apply(tk.OOM(tk.FP("a"), tk.Resolved("2026-12-19T03:05:00Z")), tk.OOM(tk.FP("b")))
	if ev[0].Kind != incident.KindUpdated || e.OOMState().Status != "open" {
		t.Fatal(ev)
	}
	ev = e.Apply(tk.OOM(tk.FP("b"), tk.Resolved("2026-12-19T03:06:00Z")))
	st := e.OOMState()
	if ev[0].Kind != incident.KindResolved || st.Status != "resolved" || len(st.PendingNotices) != 1 || st.PendingNotices[0].Kind != "resolved" {
		t.Fatal(ev, st.PendingNotices)
	}
}

func TestResolvedRetryIsNoop(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM())
	r := tk.OOM(tk.Resolved("2026-12-19T03:05:00Z"))
	if ev := e.Apply(r); ev[0].Kind != incident.KindResolved {
		t.Fatal(ev)
	}
	if ev := e.Apply(r); len(ev) != 0 {
		t.Fatal("같은 해소 알림 재전송은 아무것도 바꾸지 않는다", ev)
	}
}

func TestLateFiringRetryAfterResolveIgnored(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM())
	e.Apply(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
	e.Clock.Advance(time.Minute)
	// 해소 전에 보냈던 firing 이 늦게 도착(startsAt <= endsAt): 재발이 아니다
	if ev := e.Apply(tk.OOM()); len(ev) != 0 || e.OOMState().Status != "resolved" {
		t.Fatal(ev)
	}
}

func TestReopenWithinCooldownKeepsIncident(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM())
	e.Apply(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
	e.Clock.Advance(20 * time.Minute)
	ev := e.Apply(tk.OOM(tk.Starts("2026-12-19T03:19:00Z")))
	st := e.OOMState()
	if ev[0].Kind != incident.KindReopened || ev[0].IncidentID != "INC-001" || st.Status != "open" || st.ReopenCount != 1 {
		t.Fatal(ev, st.Status, st.ReopenCount)
	}
	if st.Steps["investigation"] != incident.StepPending { // 상태만 다시 열고 단계는 건드리지 않는다(여기서는 아직 실행 전)
		t.Fatal(st.Steps)
	}
}

func TestNewIncidentAfterCooldown(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM())
	e.Apply(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")))
	e.Clock.Advance(45 * time.Minute)
	ev := e.Apply(tk.OOM(tk.Starts("2026-12-19T03:44:00Z")))
	st := e.OOMState()
	if ev[0].Kind != incident.KindCreated || st.IncidentID != "INC-002" || st.PreviousIncidentID != "INC-001" {
		t.Fatal(ev, st.IncidentID)
	}
	for _, s := range incident.Steps {
		if st.Steps[s] != incident.StepPending {
			t.Fatal(st.Steps)
		}
	}
}

// 요청 1: 재발 이후 이전 발생의 resolved 가 늦게 도착해도 현재 장애를 닫지 않는다.
func TestStaleResolvedAfterReopenDoesNotClose(t *testing.T) {
	e := tk.NewEnv(t)
	oldResolved := tk.OOM(tk.Resolved("2026-12-19T03:05:00Z")) // startsAt 02:59 의 해소
	e.Apply(tk.OOM())
	e.Apply(oldResolved)
	e.Clock.Advance(20 * time.Minute)
	e.Apply(tk.OOM(tk.Starts("2026-12-19T03:19:00Z"))) // 재발(새 startsAt)
	if ev := e.Apply(oldResolved); len(ev) != 0 {
		t.Fatal("이전 발생의 resolved 재전송은 무시해야 한다", ev)
	}
	// startsAt 이 비어 있어도 endsAt 이 현재 발생보다 이르면 이전 발생이다
	if ev := e.Apply(tk.OOM(tk.Starts(""), tk.Resolved("2026-12-19T03:05:00Z"))); len(ev) != 0 {
		t.Fatal(ev)
	}
	if st := e.OOMState(); st.Status != "open" || st.Fingerprints["fp-inference-worker-oom"].Status != "firing" {
		t.Fatal("현재 장애는 열려 있어야 한다", st.Status)
	}
	// 현재 발생의 resolved 는 정상적으로 닫는다
	e.Clock.Advance(5 * time.Minute)
	if ev := e.Apply(tk.OOM(tk.Starts("2026-12-19T03:19:00Z"), tk.Resolved("2026-12-19T03:24:00Z"))); len(ev) != 1 || ev[0].Kind != incident.KindResolved {
		t.Fatal(ev)
	}
}

// 쿨다운 뒤 새 INC 가 열린 다음, 이전 INC 시절의 resolved 가 늦게 와도 새 INC 를 닫지 않는다.
func TestStaleResolvedAfterNewIncident(t *testing.T) {
	e := tk.NewEnv(t)
	oldResolved := tk.OOM(tk.Resolved("2026-12-19T03:05:00Z"))
	e.Apply(tk.OOM())
	e.Apply(oldResolved)
	e.Clock.Advance(45 * time.Minute)
	e.Apply(tk.OOM(tk.Starts("2026-12-19T03:44:00Z")))
	if ev := e.Apply(oldResolved); len(ev) != 0 || e.OOMState().Status != "open" || e.OOMState().IncidentID != "INC-002" {
		t.Fatal(ev)
	}
}

// 해소를 못 본 채 같은 fingerprint 의 새 발생이 오면 최신 발생 기준으로 비교한다.
func TestNewerFiringUpdatesStartsAt(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM())
	e.Apply(tk.OOM(tk.Starts("2026-12-19T03:10:00Z")))
	if ev := e.Apply(tk.OOM(tk.Resolved("2026-12-19T03:05:00Z"))); len(ev) != 0 {
		t.Fatal("02:59 발생의 해소는 03:10 발생을 닫지 않는다", ev)
	}
}

func TestSkipsNonIncidentOpsAndOtherEnv(t *testing.T) {
	e := tk.NewEnv(t)
	other := tk.OOM()
	other.Labels = map[string]string{"alertname": "PGPodPending", "severity": "warning"}
	ev, skipped, err := e.Mgr.Apply(e.Ctx, []incident.RawAlert{other, tk.OOM(tk.Label("environment", "prod"))})
	if err != nil || len(ev) != 0 || len(skipped) != 2 {
		t.Fatal(ev, skipped, err)
	}
}

func TestInvalidStatus(t *testing.T) {
	e := tk.NewEnv(t)
	var ie *incident.InvalidError
	if _, _, err := e.Mgr.Apply(e.Ctx, []incident.RawAlert{tk.OOM(tk.Status("weird"))}); !errors.As(err, &ie) {
		t.Fatal(err)
	}
}

// 같은 알림 20개가 동시에 와도 INC 는 1개다. 번호는 겹치지 않는다(빈 번호는 생길 수 있다).
func TestConcurrentCreationSingleIncident(t *testing.T) {
	e := tk.NewEnv(t)
	var mu sync.Mutex
	var events []incident.Event
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ev, _, err := e.Mgr.Apply(e.Ctx, []incident.RawAlert{tk.OOM()})
			if err != nil && !errors.Is(err, incident.ErrConflictExhausted) {
				t.Error(err)
			}
			mu.Lock()
			events = append(events, ev...)
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()
	created, ids := 0, map[string]bool{}
	for _, ev := range events {
		ids[ev.IncidentID] = true
		if ev.Kind == incident.KindCreated {
			created++
		}
	}
	if created != 1 || len(ids) != 1 || !ids[e.OOMState().IncidentID] {
		t.Fatal(created, ids)
	}
}

// 강제 경합: 두 요청이 모두 "상태 없음"을 읽은 뒤 동시에 만든다. If-None-Match 때문에 한쪽은 412 -> 다시 읽고 updated.
// Barrier 는 쓰기(put) 직전에 둔다: 두 요청 모두 읽기를 마친 상태가 보장된다.
func TestForcedRaceOnCreate(t *testing.T) {
	e := tk.NewEnv(t)
	e.Store.Hook = tk.Barrier(2, func(op, key string) bool { return op == "put" && strings.HasPrefix(key, "state/open/") })
	var mu sync.Mutex
	var kinds []incident.Kind
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ev, _, err := e.Mgr.Apply(e.Ctx, []incident.RawAlert{tk.OOM()})
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			for _, x := range ev {
				kinds = append(kinds, x.Kind)
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(kinds) != 2 || (kinds[0] == kinds[1]) {
		t.Fatal("created 1 + updated 1 이어야 한다", kinds)
	}
}

func TestPreconditionRetryThenSuccess(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM())
	n := 0
	e.Store.Hook = func(op, key string) error {
		if op == "put" && strings.HasPrefix(key, "state/open/") && n < 2 {
			n++
			return store.ErrPrecondition // 다른 요청이 그사이 바꿨다
		}
		return nil
	}
	e.Clock.Advance(time.Minute)
	if ev := e.Apply(tk.OOM()); ev[0].Kind != incident.KindUpdated || n != 2 {
		t.Fatal(ev, n)
	}
}

func TestConflictExhausted(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM())
	e.Store.Hook = func(op, key string) error {
		if op == "put" {
			return store.ErrPrecondition
		}
		return nil
	}
	if _, _, err := e.Mgr.Apply(e.Ctx, []incident.RawAlert{tk.OOM()}); !errors.Is(err, incident.ErrConflictExhausted) || !errors.Is(err, store.ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestStoreErrorPropagatesWithoutCreating(t *testing.T) {
	e := tk.NewEnv(t)
	e.Store.Hook = func(op, key string) error {
		if op == "get" {
			return errors.Join(store.ErrUnavailable, errors.New("403 AccessDenied"))
		}
		return nil
	}
	if _, _, err := e.Mgr.Apply(e.Ctx, []incident.RawAlert{tk.OOM()}); !errors.Is(err, store.ErrUnavailable) {
		t.Fatal(err)
	}
	e.Store.Hook = nil
	if len(e.Store.Keys()) != 0 {
		t.Fatal("403 을 \"없음\"으로 보고 사건을 만들면 안 된다", e.Store.Keys())
	}
}

// 요청 4: 사건 상태 JSON 과 알림 기록에도 마스킹을 적용한다.
func TestStateAndNotificationRecordMasked(t *testing.T) {
	e := tk.NewEnv(t)
	e.Apply(tk.OOM(tk.Label("description", "login failed password=hunter2 for admin@example.com")))
	st := e.Raw(tk.StateKey("oom", "inference-worker"))
	if strings.Contains(st, "hunter2") || strings.Contains(st, "admin@example.com") {
		t.Fatal("상태 JSON 에 비밀이 남았다", st)
	}
	keys, _ := e.Store.List(e.Ctx, "incidents/")
	if len(keys) != 1 || !strings.Contains(keys[0], "/notifications/") {
		t.Fatal(keys)
	}
	if rec := e.Raw(keys[0]); strings.Contains(rec, "hunter2") {
		t.Fatal("알림 기록에 비밀이 남았다", rec)
	}
}

// L4 Lambda(Python)와 공유하는 상태 형식: golden 파일과 같아야 하고, 모르는 필드는 보존한다.
func TestStateGoldenAndUnknownFields(t *testing.T) {
	k := incident.Key{Environment: "dev", Cluster: "pg-dev", Namespace: "parking-guardian", Workload: "inference-worker", FaultClass: "oom"}
	st := incident.NewState(k, "INC-001", []incident.Alert{{Fingerprint: "fp1", Status: "firing", StartsAt: tk.T0.Add(-time.Minute),
		Labels: map[string]string{"alertname": "IO-oom", "severity": "critical"}}}, tk.T0)
	got, _ := json.MarshalIndent(st, "", "  ")
	path := filepath.Join("testdata", "state_v1.json")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		_ = os.MkdirAll("testdata", 0o755)
		_ = os.WriteFile(path, append(got, '\n'), 0o644)
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(want)) != strings.TrimSpace(string(got)) {
		t.Fatalf("상태 형식이 golden 과 다르다(L4 와 함께 바꿔야 한다):\n%s", got)
	}
	// L4 가 추가한 필드를 읽고 다시 써도 남아 있어야 한다
	var back incident.State
	in := strings.Replace(string(want), `"schema": 1,`, `"schema": 1, "agent_summary_key": "incidents/x/agent/summary.md",`, 1)
	if err := json.Unmarshal([]byte(in), &back); err != nil {
		t.Fatal(err)
	}
	back.ReopenCount = 3
	out, _ := json.Marshal(back)
	if !strings.Contains(string(out), `"agent_summary_key":"incidents/x/agent/summary.md"`) || !strings.Contains(string(out), `"reopen_count":3`) {
		t.Fatal("모르는 필드 보존", string(out))
	}
}

// 2026-12-19 개정: 다른 구성 요소가 쓰는 필드(thread, report, investigation_event, pending_action, last_action)와
// Collector 의 recovery_check 를 모두 채운 형식도 golden 으로 고정한다. L4·L5(Python)는 이 파일로 같은 형식을 시험한다.
func TestStateGoldenFull(t *testing.T) {
	k := incident.Key{Environment: "dev", Cluster: "pg-dev", Namespace: "parking-guardian", Workload: "inference-worker", FaultClass: "oom"}
	st := incident.NewState(k, "INC-001", []incident.Alert{{Fingerprint: "fp1", Status: "firing", StartsAt: tk.T0.Add(-time.Minute),
		Labels: map[string]string{"alertname": "IO-oom", "severity": "critical"}}}, tk.T0)
	at := incident.TS(tk.T0.Add(20 * time.Minute))
	task, mm := "task-1", "body"
	st.TaskID, st.MatchMethod = &task, &mm
	st.Thread = &incident.Thread{Owner: incident.OwnerApproval, Status: incident.ThreadPosted, Channel: "C0INCIDENT", TS: "1800000000.000100", ClaimedAt: at, PostedAt: at}
	st.InvestigationEvent = &incident.InvestigationEvent{Status: "completed", TaskID: task, At: at}
	st.Report = &incident.Report{Status: "bound", RequestID: "req-1", RequestedAt: at, Occurrence: 0, MessageTS: "1800000000.000100", BoundAt: at}
	st.PendingAction = &incident.PendingAction{ActionID: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2", Kind: "pr_merge",
		MessageTS: "1800000000.000100", RegisteredAt: at, Occurrence: 0,
		Target: map[string]string{"pr": "12", "head_sha": "1a2b3c4d5e6f", "diff_hash": "9f8e7d", "argo_app": "parking-guardian"}}
	st.LastAction = &incident.LastAction{ActionID: st.PendingAction.ActionID, Kind: "pr_merge", Status: "executed", ExecutedAt: at, Occurrence: 0,
		MergeSHA: "abcdef123456", ArgoApp: "parking-guardian", PodUID: "0f1e2d3c-pod-uid"}
	st.RecoveryCheck = &incident.RecoveryCheck{ActionID: st.PendingAction.ActionID, Status: incident.RecoveryApplied, AppliedAt: at, Detail: "Argo 동기화와 롤링 업데이트 완료 기준"}
	st.PendingNotices = []incident.Notice{{ID: "approval_request_failed", Kind: "approval_request_failed", Detail: "Slack 게시 실패"}}
	got, _ := json.MarshalIndent(st, "", "  ")
	path := filepath.Join("testdata", "state_v1_full.json")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		_ = os.WriteFile(path, append(got, '\n'), 0o644)
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(want)) != strings.TrimSpace(string(got)) {
		t.Fatalf("상태 형식이 golden 과 다르다(L4·L5 와 함께 바꿔야 한다):\n%s", got)
	}
	var back incident.State
	if err := json.Unmarshal(want, &back); err != nil {
		t.Fatal(err)
	}
	again, _ := json.MarshalIndent(&back, "", "  ")
	if strings.TrimSpace(string(again)) != strings.TrimSpace(string(want)) {
		t.Fatal("읽고 다시 써도 같은 형식이어야 한다", string(again))
	}
}

// 정보성 알림만 남았고 정식 스레드가 없으면 할 일이 없다(감시 루프가 헛돌지 않는다). 예외 알림이나 스레드가 있으면 할 일이 있다.
func TestHasPendingWorkInfoNoticeWaitsForThread(t *testing.T) {
	k := incident.Key{Environment: "dev", Cluster: "pg-dev", Namespace: "parking-guardian", Workload: "w", FaultClass: "oom"}
	st := incident.NewState(k, "INC-001", []incident.Alert{{Fingerprint: "f", Status: "firing", Labels: map[string]string{}}}, tk.T0)
	for _, s := range incident.Steps {
		st.Steps[s] = incident.StepDone
	}
	st.PendingNotices = []incident.Notice{{ID: "resolved-0", Kind: "resolved"}}
	if st.HasPendingWork() {
		t.Fatal("정보성 알림은 스레드를 기다린다")
	}
	st.Thread = &incident.Thread{Status: incident.ThreadClaimed}
	if st.HasPendingWork() {
		t.Fatal("게시 전 선점은 스레드가 아니다")
	}
	st.Thread = &incident.Thread{Status: incident.ThreadPosted, TS: "1.2"}
	if !st.HasPendingWork() {
		t.Fatal("스레드가 생기면 보낸다")
	}
	st.Thread = nil
	st.PendingNotices = append(st.PendingNotices, incident.Notice{ID: "x", Kind: "some_new_exception"})
	if !st.HasPendingWork() {
		t.Fatal("모르는 종류는 예외로 본다")
	}
}

// 상태에 저장되는 알림 상세·스레드 오류·복구 확인 상세도 마스킹한다.
func TestRedactNewFields(t *testing.T) {
	k := incident.Key{Environment: "dev", Cluster: "pg-dev", Namespace: "parking-guardian", Workload: "w", FaultClass: "oom"}
	st := incident.NewState(k, "INC-001", []incident.Alert{{Fingerprint: "f", Status: "firing", Labels: map[string]string{}}}, tk.T0)
	st.PendingNotices = []incident.Notice{{ID: "a", Kind: "approval_request_failed", Detail: "token=sekret1"}}
	st.Thread = &incident.Thread{Status: incident.ThreadFailed, Error: "xoxb-1234-abcd"}
	st.RecoveryCheck = &incident.RecoveryCheck{Detail: "password=pw2"}
	st.Redact()
	b, _ := json.Marshal(st)
	for _, s := range []string{"sekret1", "xoxb-1234", "pw2"} {
		if strings.Contains(string(b), s) {
			t.Fatal(s, string(b))
		}
	}
}
