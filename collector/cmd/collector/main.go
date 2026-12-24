// Command collector 는 IncidentOps Evidence Collector 다.
//
// Alertmanager 웹훅을 받아 사건(INC) 상태를 S3 에 기록하고, 응답 뒤 작업 큐가 증거 수집·CloudWatch 요약·
// Ops Agent 조사 시작을 사건당 한 번 처리한다. 정상 사건에서는 Slack 에 게시하지 않는다(조사 보고는 DevOps Agent Slack 앱).
// 감시 루프가 중단된 작업을 이어서 하고, 자동화 예외(시간 초과 포함)만 Slack 예외 스레드로 보고한다.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/Containerxox/IncidentOps/collector/internal/config"
	"github.com/Containerxox/IncidentOps/collector/internal/evidence"
	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/mask"
	"github.com/Containerxox/IncidentOps/collector/internal/notify"
	"github.com/Containerxox/IncidentOps/collector/internal/opsagent"
	"github.com/Containerxox/IncidentOps/collector/internal/pipeline"
	secretpkg "github.com/Containerxox/IncidentOps/collector/internal/secret"
	"github.com/Containerxox/IncidentOps/collector/internal/server"
	"github.com/Containerxox/IncidentOps/collector/internal/store"
)

func main() {
	// 구조화 로그(JSON). 모든 메시지와 문자열 속성은 마스킹 Handler 를 거친다.
	log := slog.New(mask.NewHandler(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	slog.SetDefault(log)
	if err := run(log); err != nil {
		log.Error("collector 종료(오류)", "err", mask.Err(err))
		os.Exit(1)
	}
}

func kubeConfig() (*rest.Config, error) {
	cfg, err := rest.InClusterConfig()
	if errors.Is(err, rest.ErrNotInCluster) {
		cfg, err = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(clientcmd.NewDefaultClientConfigLoadingRules(), nil).ClientConfig()
	}
	if err != nil {
		return nil, err
	}
	cfg.Timeout, cfg.QPS, cfg.Burst = 10*time.Second, 5, 10 // API 서버에 부담을 주지 않게 낮게
	cfg.UserAgent = "incidentops-collector"
	return cfg, nil
}

func run(log *slog.Logger) error {
	s, err := config.FromEnv(os.Getenv)
	if err != nil {
		return err
	}
	if s.Bucket == "" || s.LogGroup == "" || s.SlackChannel == "" {
		return errors.New("IO_BUCKET, IO_LOG_GROUP, IO_SLACK_CHANNEL 이 필요하다")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// 권한은 Pod Identity(TF-IO 역할)로 받는다. 장기 Access Key 를 쓰지 않는다.
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(s.Region), awsconfig.WithRetryMaxAttempts(2))
	if err != nil {
		return err
	}
	kc, err := kubeConfig()
	if err != nil {
		return err
	}
	core, err := kubernetes.NewForConfig(kc)
	if err != nil {
		return err
	}
	dyn, err := dynamic.NewForConfig(kc)
	if err != nil {
		return err
	}
	secret := func(name string) func() string {
		f := &config.SecretFile{Path: filepath.Join(s.SecretsDir, name)}
		return f.Get
	}

	st := &store.S3{Client: s3.NewFromConfig(awsCfg), Bucket: s.Bucket, OpTimeout: 3 * time.Second}
	mgr := &incident.Manager{Store: st, Env: s.Environment, Cluster: s.Cluster, Cooldown: s.Cooldown, Log: log}
	httpc := &http.Client{Timeout: 15 * time.Second}
	col := &evidence.Collector{
		Kube: &evidence.KubeClient{Core: core, Dynamic: dyn},
		Prom: &evidence.HTTPProm{BaseURL: s.PrometheusURL, Client: httpc},
		Loki: &evidence.HTTPLoki{BaseURL: s.LokiURL, Tenant: s.LokiTenant, Client: httpc},
		Cfg: evidence.Config{TargetNamespace: s.TargetNamespace, KedaNamespace: s.KedaNamespace, KarpenterNamespace: s.KarpenterNamespace,
			ArgoNamespace: s.ArgoNamespace, ConfigRepoURL: s.ConfigRepoURL, CallTimeout: s.EvidenceCallTimeout, Concurrency: s.EvidenceConcurrency,
			FileMaxBytes: s.EvidenceFileMax, TotalMaxBytes: s.EvidenceTotalMax, RangeWindow: s.RangeWindow, RangeStep: s.RangeStep,
			NodeJournal: s.NodeJournal, MinRouteSamples: s.MinRouteSamples, ConfigPRWorkloads: s.ConfigPRWorkloads},
		Log: log,
	}
	// Ops Agent 웹훅·Slack 봇 토큰은 Pod Identity 로 Secrets Manager 에서 직접 읽는다(D45). 시작할 때는 조회하지 않는다:
	// 일시 장애로 Pod 가 재시작을 반복하지 않게, 쓰는 시점에 조회하고 실패하면 그 작업만 나중에 다시 한다.
	sm := secretsmanager.NewFromConfig(awsCfg)
	webhook := &secretpkg.Cached{Client: sm, Name: s.SecretOpsAgentWebhook}
	slackBot := &secretpkg.Cached{Client: sm, Name: s.SecretSlackBot}
	agent := &opsagent.Client{
		URL: webhook.Field("url"), Secret: webhook.Field("secret"), Auth: s.WebhookAuth,
		Transport:   &opsagent.HTTPTransport{Client: &http.Client{}, Timeout: s.WebhookTimeout},
		MaxAttempts: s.WebhookMaxAttempts, Retry5xx: s.WebhookRetry5xx,
	}
	p := &pipeline.Pipeline{
		Mgr: mgr, Store: st, Evidence: col, Agent: agent, Bucket: s.Bucket, Channel: s.SlackChannel, AWSHints: s.AWSResourceHints,
		Slack:           &notify.Slack{Bot: slackBot.TokenField("token"), Channel: s.SlackChannel},
		Summary:         &notify.CloudWatch{Client: cloudwatchlogs.NewFromConfig(awsCfg), Group: s.LogGroup, Stream: s.LogStream},
		StepMaxAttempts: s.StepMaxAttempts, ClaimStaleAfter: s.ClaimStaleAfter, DescriptionMaxChars: s.DescriptionMax, Log: log,
	}
	q := pipeline.NewQueue(s.QueueSize, s.Workers, s.JobTimeout, func(ctx context.Context, j pipeline.Job) {
		p.Run(ctx, j.StateKey, j.IncidentID)
	}, log)
	w := &pipeline.Watcher{Mgr: mgr, Queue: q, NoTaskAfter: s.NoTaskAfter, InvestigationTimeout: s.InvestigationTimeout,
		ReportTimeout: s.ReportTimeout, RecoveryCheckAfter: s.RecoveryCheckAfter, ApplyDeadline: s.ApplyDeadline, Recovery: col, Log: log}
	h := &server.Handler{Mgr: mgr, Token: secret("collector-token"), MaxBody: s.MaxBodyBytes, Deadline: s.RequestDeadline, Log: log,
		Dispatch: func(events []incident.Event) {
			for _, j := range pipeline.JobsFor(events) {
				q.Submit(j) // 기다리지 않는다. 못 넣으면 감시 루프가 다시 넣는다
			}
		}}
	ln, err := net.Listen("tcp", s.ListenAddr)
	if err != nil {
		return err
	}
	log.Info("collector 시작", "addr", s.ListenAddr, "env", s.Environment, "cluster", s.Cluster, "workers", s.Workers, "queue", s.QueueSize)
	return serve(ctx, server.NewServer(s.ListenAddr, h), ln, q, w, s.WatchInterval, s.ShutdownTimeout, log)
}

// serve 는 서버·작업자·감시 루프를 실행하고, ctx 가 끝나면(SIGTERM) 정해진 순서로 멈춘다.
//  1. 새 요청을 받지 않고 처리 중인 요청을 끝낸다(http.Server.Shutdown)
//  2. 감시 루프를 멈춘다
//  3. 큐를 닫고 실행 중인 작업만 기다린다(마감이 지나면 취소). 시작하지 않은 작업은 S3 에 pending 으로 남아 다음 Pod 가 이어서 한다
func serve(ctx context.Context, srv *http.Server, ln net.Listener, q *pipeline.Queue, w *pipeline.Watcher,
	interval, shutdownTimeout time.Duration, log *slog.Logger) error {
	workCtx, cancelWork := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelWork()
	q.Start(workCtx)

	watchCtx, stopWatch := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); w.Run(watchCtx, interval) }()

	errc := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
		close(errc)
	}()

	var serveErr error
	select {
	case <-ctx.Done():
		log.Info("종료 신호를 받았다")
	case serveErr = <-errc:
		log.Error("HTTP 서버 오류", "err", mask.Err(serveErr))
	}
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		log.Warn("HTTP 종료 마감 초과", "err", mask.Err(err))
	}
	stopWatch()
	wg.Wait()
	if err := q.Shutdown(sctx); err != nil {
		log.Warn("작업 종료 마감 초과: 실행 중 작업을 취소했다(남은 단계는 다음 Pod 가 이어서 한다)", "err", mask.Err(err))
	}
	log.Info("collector 종료")
	return serveErr
}
