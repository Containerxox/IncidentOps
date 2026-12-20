package pipeline

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/mask"
)

// Job 은 사건 하나의 후속 작업이다.
type Job struct {
	StateKey   string
	IncidentID string
}

// JobsFor 는 수신 이벤트 중 후속 작업이 필요한 것만 고른다(updated 는 새로 할 일이 없다).
func JobsFor(events []incident.Event) []Job {
	var jobs []Job
	for _, e := range events {
		switch e.Kind {
		case incident.KindCreated, incident.KindReopened, incident.KindResolved:
			jobs = append(jobs, Job{e.StateKey, e.IncidentID})
		}
	}
	return jobs
}

// Submitter 는 작업을 넣는 쪽 인터페이스다(수신 API, 감시 루프).
type Submitter interface {
	Submit(Job) bool
}

// Queue 는 크기가 정해진 작업 큐와 고정 개수의 작업자(goroutine)다.
//   - 같은 Job 은 이 프로세스 안에서 동시에 하나만 실행된다(inflight). 다른 Pod 와는 S3 선점으로 막는다.
//   - 큐가 가득 차면 넣지 않고 false 를 돌려준다. 진행 상태가 S3 에 있으므로 감시 루프가 다음 주기에 다시 넣는다.
//   - Shutdown 은 새 작업을 받지 않고, 시작하지 않은 작업은 버리고(S3 에 pending 으로 남는다), 실행 중인 작업만 기다린다.
type Queue struct {
	run        func(ctx context.Context, j Job)
	jobs       chan Job
	workers    int
	jobTimeout time.Duration
	log        *slog.Logger

	mu       sync.Mutex
	inflight map[Job]bool
	closed   bool
	stopping atomic.Bool
	wg       sync.WaitGroup
	cancel   context.CancelFunc
}

// NewQueue 는 큐를 만든다. size·workers·jobTimeout 은 초기값이며 EKS 검증에서 측정 후 조정한다.
func NewQueue(size, workers int, jobTimeout time.Duration, run func(ctx context.Context, j Job), log *slog.Logger) *Queue {
	if size < 1 {
		size = 100
	}
	if workers < 1 {
		workers = 2
	}
	if jobTimeout <= 0 {
		jobTimeout = 2 * time.Minute
	}
	if log == nil {
		log = slog.Default()
	}
	return &Queue{run: run, jobs: make(chan Job, size), workers: workers, jobTimeout: jobTimeout, log: log, inflight: map[Job]bool{}}
}

// Start 는 작업자를 시작한다. ctx 가 취소되면 실행 중인 작업도 취소된다.
func (q *Queue) Start(ctx context.Context) {
	ctx, q.cancel = context.WithCancel(ctx)
	for range q.workers {
		q.wg.Add(1)
		go q.worker(ctx)
	}
}

func (q *Queue) worker(ctx context.Context) {
	defer q.wg.Done()
	for j := range q.jobs {
		if !q.stopping.Load() {
			q.exec(ctx, j)
		}
		q.mu.Lock()
		delete(q.inflight, j)
		q.mu.Unlock()
	}
}

func (q *Queue) exec(ctx context.Context, j Job) {
	ctx, cancel := context.WithTimeout(ctx, q.jobTimeout)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			q.log.Error("pipeline panic", "incident_id", j.IncidentID, "panic", mask.Text(fmt.Sprint(p)))
		}
	}()
	q.run(ctx, j)
}

// Submit 은 기다리지 않는다. false: 이미 실행·대기 중, 큐 가득 참, 종료 중.
func (q *Queue) Submit(j Job) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.inflight[j] {
		return false
	}
	select {
	case q.jobs <- j:
		q.inflight[j] = true
		return true
	default:
		q.log.Warn("작업 큐가 가득 찼다(감시 루프가 다시 넣는다)", "incident_id", j.IncidentID, "size", cap(q.jobs))
		return false
	}
}

// Len 은 대기 중인 작업 수다.
func (q *Queue) Len() int { return len(q.jobs) }

// Stopping 은 Shutdown 이 시작됐는지 알려 준다(이후 새 작업과 대기 작업은 실행하지 않는다).
func (q *Queue) Stopping() bool { return q.stopping.Load() }

// Shutdown 은 새 작업을 막고 실행 중인 작업이 끝나기를 ctx 마감까지 기다린다. 마감이 지나면 실행 중인 작업을 취소한다.
func (q *Queue) Shutdown(ctx context.Context) error {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		q.stopping.Store(true)
		close(q.jobs)
	}
	q.mu.Unlock()
	done := make(chan struct{})
	go func() { q.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		if q.cancel != nil {
			q.cancel() // 웹훅 결과 기록은 WithoutCancel 로 끝까지 한다
		}
		<-done
		return ctx.Err()
	}
}
