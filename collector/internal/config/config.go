// Package config 는 설정이다. 값은 환경변수(IO_*), 비밀은 파일(Kubernetes Secret 마운트)에서 읽는다. 비밀 값은 로그에 남기지 않는다.
package config

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Settings 는 실행 설정이다. [가정] 표시 값은 초기값이며 EKS 검증 단계에서 측정한 결과로 조정한다.
type Settings struct {
	Environment        string
	Cluster            string
	TargetNamespace    string
	Region             string
	Bucket             string
	LogGroup           string
	LogStream          string
	SlackChannel       string
	PrometheusURL      string
	LokiURL            string
	LokiTenant         string
	ConfigRepoURL      string
	KedaNamespace      string
	KarpenterNamespace string
	ArgoNamespace      string
	ListenAddr         string
	SecretsDir         string // 마운트 비밀(collector-token, ESO 경유)만 이 폴더에서 읽는다

	// Collector 가 Pod Identity 로 직접 읽는 Secrets Manager 비밀의 **이름**(값이 아니다, D45). Terraform var.secret_names 와 같다
	SecretOpsAgentWebhook string // JSON {"url","secret"}
	SecretSlackBot        string // 문자열 또는 JSON {"token"}

	Cooldown    time.Duration // [가정] 해소 후 이 시간 안 재발은 같은 INC
	NoTaskAfter time.Duration // [가정] 웹훅 성공 후 확정 조사 ID 가 이 시간 동안 없으면 보고

	InvestigationTimeout time.Duration // [가정] 조사 연결 후 끝난 이벤트가 이 시간 동안 없으면 보고(60분)
	ReportTimeout        time.Duration // [가정] 승인 요청 선점 후 완료가 이 시간 동안 없으면 보고(30분)
	RecoveryCheckAfter   time.Duration // [가정] 복구 적용 확인 후 알림 상태를 볼 때까지(15분)
	ApplyDeadline        time.Duration // [가정] 복구 실행 후 적용(Argo 동기화·롤링 업데이트) 확인을 기다리는 한도(30분)
	NodeJournal          bool          // 노드 journal Loki 질의(Config I8 적용 뒤 true)
	MinRouteSamples      int           // [가정] route 별 5xx 비율을 요약에 쓰는 최소 요청 수(5분, 20건)
	AWSResourceHints     string        // Ops Agent 에 알려 줄 RDS·SQS 이름(읽기 전용 CloudWatch 확인용). URL·계정 ID 는 넣지 않는다
	ClaimStaleAfter      time.Duration // 선점 후 결과가 없으면 중단된 것으로 본다
	RequestDeadline      time.Duration // Alertmanager timeout 10s 보다 짧게
	MaxBodyBytes         int64

	WebhookAuth        string        // hmac(일반 웹훅 v1) | bearer(v2)
	WebhookTimeout     time.Duration // 요청 하나
	WebhookMaxAttempts int
	WebhookRetry5xx    bool // 기본 false: 5xx 는 처리됐을 수 있어 다시 보내지 않는다(단계 3 확인 후 결정)
	DescriptionMax     int  // [가정] V14

	EvidenceFileMax     int
	EvidenceTotalMax    int
	EvidenceCallTimeout time.Duration // [가정]
	EvidenceConcurrency int           // [가정]
	RangeWindow         time.Duration // [가정] OOM 메모리 추이 기간
	RangeStep           time.Duration // [가정]

	StepMaxAttempts   int
	WatchInterval     time.Duration
	Workers           int           // [가정]
	QueueSize         int           // [가정]
	JobTimeout        time.Duration // [가정]
	ShutdownTimeout   time.Duration // [가정] terminationGracePeriodSeconds(45) 안에 끝나야 한다
	ConfigPRWorkloads string        // 설정 복원 PR 대상 workload(쉼표 구분). 비어 있으면 긴 이력을 수집하지 않는다
}

// Defaults 는 기본값이다.
func Defaults() Settings {
	return Settings{
		Environment: "dev", Cluster: "pg-dev", TargetNamespace: "parking-guardian", Region: "ap-northeast-2", LogStream: "collector",
		PrometheusURL: "http://monitoring-kube-prometheus-prometheus.monitoring.svc:9090", LokiURL: "http://loki.monitoring.svc:3100",
		LokiTenant: "pg", ConfigRepoURL: "https://github.com/Containerxox/Parking-guardian-config",
		KedaNamespace: "keda", KarpenterNamespace: "karpenter", ArgoNamespace: "argocd", ListenAddr: ":8080", SecretsDir: "/etc/incidentops",
		SecretOpsAgentWebhook: "incidentops/dev/ops-agent-webhook", SecretSlackBot: "incidentops/dev/slack-bot",
		Cooldown: 30 * time.Minute, NoTaskAfter: 10 * time.Minute, ClaimStaleAfter: 5 * time.Minute,
		InvestigationTimeout: 60 * time.Minute, ReportTimeout: 30 * time.Minute, RecoveryCheckAfter: 15 * time.Minute, ApplyDeadline: 30 * time.Minute,
		MinRouteSamples: 20,
		RequestDeadline: 8 * time.Second, MaxBodyBytes: 1 << 20,
		WebhookAuth: "hmac", WebhookTimeout: 10 * time.Second, WebhookMaxAttempts: 3, DescriptionMax: 4000,
		EvidenceFileMax: 256 * 1024, EvidenceTotalMax: 2 * 1024 * 1024, EvidenceCallTimeout: 10 * time.Second, EvidenceConcurrency: 4,
		RangeWindow: 30 * time.Minute, RangeStep: 30 * time.Second,
		StepMaxAttempts: 5, WatchInterval: time.Minute, Workers: 2, QueueSize: 100, JobTimeout: 2 * time.Minute, ShutdownTimeout: 30 * time.Second,
	}
}

// FromEnv 는 기본값에 환경변수를 덮어쓴다. getenv 는 os.Getenv 또는 테스트용 함수다.
func FromEnv(getenv func(string) string) (Settings, error) {
	s := Defaults()
	str := map[string]*string{
		"IO_ENVIRONMENT": &s.Environment, "IO_CLUSTER": &s.Cluster, "IO_TARGET_NAMESPACE": &s.TargetNamespace, "IO_REGION": &s.Region,
		"IO_BUCKET": &s.Bucket, "IO_LOG_GROUP": &s.LogGroup, "IO_LOG_STREAM": &s.LogStream, "IO_SLACK_CHANNEL": &s.SlackChannel,
		"IO_PROMETHEUS_URL": &s.PrometheusURL, "IO_LOKI_URL": &s.LokiURL, "IO_LOKI_TENANT": &s.LokiTenant,
		"IO_CONFIG_REPO_URL": &s.ConfigRepoURL, "IO_KEDA_NAMESPACE": &s.KedaNamespace, "IO_KARPENTER_NAMESPACE": &s.KarpenterNamespace,
		"IO_ARGOCD_NAMESPACE": &s.ArgoNamespace, "IO_LISTEN_ADDR": &s.ListenAddr, "IO_SECRETS_DIR": &s.SecretsDir, "IO_WEBHOOK_AUTH": &s.WebhookAuth,
		"IO_AWS_RESOURCE_HINTS":       &s.AWSResourceHints,
		"IO_CONFIG_PR_WORKLOADS":      &s.ConfigPRWorkloads,
		"IO_SECRET_OPS_AGENT_WEBHOOK": &s.SecretOpsAgentWebhook, "IO_SECRET_SLACK_BOT": &s.SecretSlackBot,
	}
	for k, p := range str {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			*p = v
		}
	}
	dur := map[string]*time.Duration{
		"IO_COOLDOWN": &s.Cooldown, "IO_NO_TASK_AFTER": &s.NoTaskAfter, "IO_CLAIM_STALE_AFTER": &s.ClaimStaleAfter,
		"IO_REQUEST_DEADLINE": &s.RequestDeadline, "IO_WEBHOOK_TIMEOUT": &s.WebhookTimeout, "IO_EVIDENCE_CALL_TIMEOUT": &s.EvidenceCallTimeout,
		"IO_RANGE_WINDOW": &s.RangeWindow, "IO_RANGE_STEP": &s.RangeStep, "IO_WATCH_INTERVAL": &s.WatchInterval,
		"IO_JOB_TIMEOUT": &s.JobTimeout, "IO_SHUTDOWN_TIMEOUT": &s.ShutdownTimeout,
		"IO_INVESTIGATION_TIMEOUT": &s.InvestigationTimeout, "IO_REPORT_TIMEOUT": &s.ReportTimeout,
		"IO_RECOVERY_CHECK_AFTER": &s.RecoveryCheckAfter, "IO_APPLY_DEADLINE": &s.ApplyDeadline,
	}
	for k, p := range dur {
		if v := getenv(k); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				return s, fmt.Errorf("%s: 잘못된 시간 %q", k, v)
			}
			*p = d
		}
	}
	ints := map[string]*int{"IO_WORKERS": &s.Workers, "IO_QUEUE_SIZE": &s.QueueSize, "IO_EVIDENCE_CONCURRENCY": &s.EvidenceConcurrency,
		"IO_WEBHOOK_MAX_ATTEMPTS": &s.WebhookMaxAttempts, "IO_STEP_MAX_ATTEMPTS": &s.StepMaxAttempts, "IO_MIN_ROUTE_SAMPLES": &s.MinRouteSamples}
	for k, p := range ints {
		if v := getenv(k); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return s, fmt.Errorf("%s: 잘못된 값 %q", k, v)
			}
			*p = n
		}
	}
	for k, p := range map[string]*bool{"IO_WEBHOOK_RETRY_5XX": &s.WebhookRetry5xx, "IO_NODE_JOURNAL": &s.NodeJournal} {
		if v := getenv(k); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return s, fmt.Errorf("%s: %q", k, v)
			}
			*p = b
		}
	}
	if s.WebhookAuth != "hmac" && s.WebhookAuth != "bearer" {
		return s, fmt.Errorf("IO_WEBHOOK_AUTH 는 hmac 또는 bearer")
	}
	for k, v := range map[string]string{"IO_SECRET_OPS_AGENT_WEBHOOK": s.SecretOpsAgentWebhook, "IO_SECRET_SLACK_BOT": s.SecretSlackBot} {
		// 이름 대신 값(토큰·URL)을 넣는 실수를 막는다
		if !secretName.MatchString(v) || strings.HasPrefix(v, "xox") || strings.Contains(v, "//") {
			return s, fmt.Errorf("%s 는 Secrets Manager 비밀 이름이어야 한다", k)
		}
	}
	if s.RequestDeadline >= 10*time.Second {
		return s, fmt.Errorf("IO_REQUEST_DEADLINE 은 Alertmanager timeout(10s)보다 짧아야 한다")
	}
	return s, nil
}

// secretName 은 Secrets Manager 이름 형식이다(값을 잘못 넣어도 공백·따옴표·콜론 등으로 대부분 거부된다).
var secretName = regexp.MustCompile(`^[A-Za-z0-9/_+=.@-]{1,512}$`)

// SecretFile 은 마운트된 Secret 파일이다. 내용이 바뀌면(ESO 갱신, 토큰 교체) 다시 읽는다. 파일이 없으면 빈 문자열.
type SecretFile struct {
	Path  string
	mu    sync.Mutex
	mtime time.Time
	value string
}

// Get 은 현재 값을 돌려준다.
func (f *SecretFile) Get() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	fi, err := os.Stat(f.Path)
	if err != nil {
		return ""
	}
	if !fi.ModTime().Equal(f.mtime) {
		b, err := os.ReadFile(f.Path)
		if err != nil {
			return ""
		}
		f.value, f.mtime = strings.TrimSpace(string(b)), fi.ModTime()
	}
	return f.value
}
