package pipeline_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/pipeline"
	tk "github.com/Containerxox/IncidentOps/collector/internal/testkit"
)

func TestJobsFor(t *testing.T) {
	jobs := pipeline.JobsFor([]incident.Event{{Kind: incident.KindCreated, IncidentID: "A"}, {Kind: incident.KindUpdated, IncidentID: "B"},
		{Kind: incident.KindReopened, IncidentID: "C"}, {Kind: incident.KindResolved, IncidentID: "D"}})
	if len(jobs) != 3 || jobs[0].IncidentID != "A" || jobs[1].IncidentID != "C" {
		t.Fatal(jobs)
	}
}

// 같은 Job 은 실행·대기 중이면 다시 넣지 않는다. 동시에 실행되는 작업 수는 작업자 수를 넘지 않는다.
func TestQueueDedupeAndWorkerLimit(t *testing.T) {
	release := make(chan struct{})
	var running, peak, runs atomic.Int32
	q := pipeline.NewQueue(10, 2, time.Minute, func(ctx context.Context, j pipeline.Job) {
		n := running.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-release
		running.Add(-1)
		runs.Add(1)
	}, nil)
	q.Start(context.Background())
	if !q.Submit(pipeline.Job{StateKey: "k1", IncidentID: "INC-001"}) || q.Submit(pipeline.Job{StateKey: "k1", IncidentID: "INC-001"}) {
		t.Fatal("같은 작업은 한 번만")
	}
	for _, k := range []string{"k2", "k3", "k4"} {
		q.Submit(pipeline.Job{StateKey: k, IncidentID: "x"})
	}
	time.Sleep(50 * time.Millisecond)
	if peak.Load() != 2 {
		t.Fatal("작업자 2개", peak.Load())
	}
	close(release)
	eventually(t, func() bool { return runs.Load() == 4 }) // Shutdown 은 시작하지 않은 작업을 버리므로 먼저 다 끝나기를 기다린다
	_ = q.Shutdown(context.Background())
}

func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	for range 200 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("시간 안에 조건이 만족되지 않았다")
}

// 큐가 가득 차면 넣지 않는다. 상태가 S3 에 있으므로 감시 루프가 나중에 다시 넣어 처리한다.
func TestQueueFullRecoveredByWatcher(t *testing.T) {
	e := tk.NewEnv(t)
	block := make(chan struct{})
	q := pipeline.NewQueue(1, 1, time.Minute, func(ctx context.Context, j pipeline.Job) {
		if j.StateKey == "blocker" {
			<-block
			return
		}
		e.Pipeline.Run(ctx, j.StateKey, j.IncidentID)
	}, nil)
	q.Start(context.Background())
	q.Submit(pipeline.Job{StateKey: "blocker", IncidentID: "x"}) // 작업자를 붙잡는다
	time.Sleep(20 * time.Millisecond)
	q.Submit(pipeline.Job{StateKey: "filler", IncidentID: "y"}) // 큐 1칸을 채운다
	ev := e.Apply(tk.OOM())
	if q.Submit(pipeline.Job{StateKey: ev[0].StateKey, IncidentID: ev[0].IncidentID}) {
		t.Fatal("가득 찬 큐는 거절해야 한다")
	}
	close(block)
	time.Sleep(50 * time.Millisecond)
	w := &pipeline.Watcher{Mgr: e.Mgr, Queue: q, Now: e.Clock.Now}
	if n, err := w.Tick(context.Background()); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	eventually(t, func() bool { return e.OOMState().Steps["investigation"] == incident.StepDone })
	_ = q.Shutdown(context.Background())
	if len(e.Transport.Calls()) != 1 {
		t.Fatal(len(e.Transport.Calls()))
	}
}

// Shutdown: 실행 중인 작업은 끝까지 기다리고, 시작하지 않은 작업은 실행하지 않는다(S3 에 pending 으로 남는다).
func TestQueueShutdownWaitsRunningDropsQueued(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var mu sync.Mutex
	var ran []string
	q := pipeline.NewQueue(10, 1, time.Minute, func(ctx context.Context, j pipeline.Job) {
		if j.StateKey == "first" {
			close(started)
			<-release
		}
		mu.Lock()
		ran = append(ran, j.StateKey)
		mu.Unlock()
	}, nil)
	q.Start(context.Background())
	q.Submit(pipeline.Job{StateKey: "first", IncidentID: "1"})
	<-started
	q.Submit(pipeline.Job{StateKey: "second", IncidentID: "2"})
	done := make(chan error)
	go func() { done <- q.Shutdown(context.Background()) }()
	time.Sleep(30 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("실행 중인 작업을 기다려야 한다")
	default:
	}
	if q.Submit(pipeline.Job{StateKey: "third", IncidentID: "3"}) {
		t.Fatal("종료 중에는 받지 않는다")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(ran) != 1 || ran[0] != "first" {
		t.Fatal("대기 중이던 작업은 실행하지 않는다", ran)
	}
}

// Shutdown 마감이 지나면 실행 중인 작업의 context 를 취소한다.
func TestQueueShutdownDeadlineCancelsRunning(t *testing.T) {
	canceled, started := make(chan struct{}), make(chan struct{})
	q := pipeline.NewQueue(10, 1, time.Minute, func(ctx context.Context, j pipeline.Job) {
		close(started)
		<-ctx.Done()
		close(canceled)
	}, nil)
	q.Start(context.Background())
	q.Submit(pipeline.Job{StateKey: "k", IncidentID: "1"})
	<-started // 시작 전에 종료하면 대기 작업으로 보고 건너뛴다(정상 동작). 고정 대기는 바쁜 PC 에서 가끔 실패했다
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := q.Shutdown(ctx); err == nil {
		t.Fatal("마감 초과를 알려야 한다")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("실행 중인 작업이 취소되지 않았다")
	}
}

// 작업 하나의 제한 시간(jobTimeout)이 지나면 그 작업의 context 가 끝난다. panic 은 작업자를 죽이지 않는다.
func TestQueueJobTimeoutAndPanic(t *testing.T) {
	var timedOut atomic.Bool
	done := make(chan struct{}, 2)
	q := pipeline.NewQueue(10, 1, 30*time.Millisecond, func(ctx context.Context, j pipeline.Job) {
		defer func() { done <- struct{}{} }()
		if j.StateKey == "panic" {
			panic("boom")
		}
		<-ctx.Done()
		timedOut.Store(true)
	}, nil)
	q.Start(context.Background())
	q.Submit(pipeline.Job{StateKey: "panic", IncidentID: "1"})
	q.Submit(pipeline.Job{StateKey: "slow", IncidentID: "2"})
	<-done
	<-done
	_ = q.Shutdown(context.Background())
	if !timedOut.Load() {
		t.Fatal("jobTimeout")
	}
}
