package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/pipeline"
	"github.com/Containerxox/IncidentOps/collector/internal/server"
	tk "github.com/Containerxox/IncidentOps/collector/internal/testkit"
)

// 종료 순서: SIGTERM(ctx 취소) -> 새 요청 거부 -> 감시 루프 정지 -> 실행 중인 작업 완료 대기 -> 종료.
// 시작하지 않은 작업은 실행하지 않고 S3 에 pending 으로 남아, 다음 Pod 의 감시 루프가 이어서 처리한다.
func TestServeGracefulShutdown(t *testing.T) {
	e := tk.NewEnv(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	running := make(chan struct{})
	release := make(chan struct{})
	var finished atomic.Bool
	q := pipeline.NewQueue(10, 1, time.Minute, func(ctx context.Context, j pipeline.Job) {
		if j.StateKey == "slow" {
			close(running)
			<-release
			finished.Store(true)
			return
		}
		e.Pipeline.Run(ctx, j.StateKey, j.IncidentID)
	}, log)
	w := &pipeline.Watcher{Mgr: e.Mgr, Queue: q, Now: e.Clock.Now, Log: log}
	h := &server.Handler{Mgr: e.Mgr, Token: func() string { return "t" }, Log: log, Dispatch: func(ev []incident.Event) {}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := "http://" + ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- serve(ctx, server.NewServer("", h), ln, q, w, time.Hour, 5*time.Second, log) }()

	waitHTTP(t, addr+"/healthz")
	q.Submit(pipeline.Job{StateKey: "slow", IncidentID: "1"})
	<-running
	e.Apply(tk.OOM())                                                                               // 응답 뒤 큐에 넣기 전이라고 가정: 상태에 pending 이 남는다
	q.Submit(pipeline.Job{StateKey: tk.StateKey("oom", "inference-worker"), IncidentID: "INC-001"}) // 대기열에 들어간 작업

	cancel() // SIGTERM
	// 리스너가 닫힐 때까지 기다린다(고정 sleep 은 -race 에서 흔들릴 수 있다). 2초 안에 닫히지 않으면 실패
	refused := false
	for range 200 {
		r, err := http.Get(addr + "/healthz")
		if err != nil {
			refused = true
			break
		}
		r.Body.Close()
		time.Sleep(10 * time.Millisecond)
	}
	if !refused {
		t.Fatal("종료 중에는 새 요청을 받지 않는다")
	}
	select {
	case <-done:
		t.Fatal("실행 중인 작업을 기다려야 한다")
	default:
	}
	// serve 는 HTTP 종료 -> 감시 루프 정지 -> 큐 종료 순서로 진행한다. 큐 종료가 시작된 뒤에 실행 중 작업을 끝낸다
	// (그 전에 끝내면 큐가 아직 열려 있어 대기 작업이 실행되는 것이 정상 동작이다)
	for i := 0; !q.Stopping(); i++ {
		if i > 500 {
			t.Fatal("큐 종료가 시작되지 않았다")
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !finished.Load() {
		t.Fatal("실행 중인 작업은 끝까지 했다")
	}
	if len(e.Transport.Calls()) != 0 || e.OOMState().Steps["investigation"] != incident.StepPending {
		t.Fatal("대기열 작업은 실행하지 않고 pending 으로 남는다", e.OOMState().Steps)
	}
	// 다음 Pod: 시작하자마자 감시 루프가 이어서 처리한다
	if n := e.Tick(); n != 1 || len(e.Transport.Calls()) != 1 {
		t.Fatal(n, len(e.Transport.Calls()))
	}
}

func waitHTTP(t *testing.T, url string) {
	t.Helper()
	for range 100 {
		if r, err := http.Get(url); err == nil {
			r.Body.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("서버가 뜨지 않았다")
}
