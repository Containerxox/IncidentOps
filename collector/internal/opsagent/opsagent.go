// Package opsagent 는 AWS Ops Agent 웹훅으로 조사를 시작한다.
//
// 형식 [추정: 공식 문서 검색 결과, 단계 3 콘솔에서 재확인 V14·V28]:
//
//	POST JSON {eventType:"incident", incidentId, action, priority, title, description?, timestamp?, service?, data?}
//	일반 웹훅(v1) 인증: x-amzn-event-timestamp, x-amzn-event-signature = base64(HMAC-SHA256(secret, "<timestamp>:<body>"))
//	v2: Authorization: Bearer <token>
//
// 재시도 원칙(중복 조사 방지). "다시 보내도 조사가 두 번 생기지 않는다"가 확실할 때만 다시 보낸다.
//   - 요청 본문을 다 쓰기 전에 실패(연결 거부, DNS, TLS): 서버가 받지 못했다 -> 재시도
//   - 429: 서버가 처리하지 않고 거절했다 -> 재시도
//   - 5xx: 게이트웨이 오류(502·504)나 내부 오류는 뒤쪽에서 이미 조사를 만든 뒤일 수 있다 -> 기본은 재시도하지 않고 ambiguous.
//     같은 incidentId 를 다시 받으면 Ops Agent 가 중복을 막는지 단계 3에서 확인되면 Retry5xx 로 켠다.
//   - 요청을 보낸 뒤 응답 전에 끊김·timeout: 처리됐을 수 있다 -> ambiguous
//   - 그 밖의 4xx: 다시 보내도 같다 -> rejected
package opsagent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/mask"
	"github.com/Containerxox/IncidentOps/collector/internal/secret"
)

// 결과 상태
const (
	StatusSent      = "sent"
	StatusAmbiguous = "ambiguous"
	StatusFailed    = "failed"
	StatusRejected  = "rejected"
)

// NotSentError: 요청이 서버에 닿지 않았다(다시 보내도 안전).
type NotSentError struct{ Err error }

func (e *NotSentError) Error() string { return "not sent: " + e.Err.Error() }
func (e *NotSentError) Unwrap() error { return e.Err }

// AmbiguousError: 요청은 보냈지만 응답을 받지 못했다(처리됐을 수 있음).
type AmbiguousError struct{ Err error }

func (e *AmbiguousError) Error() string { return "ambiguous: " + e.Err.Error() }
func (e *AmbiguousError) Unwrap() error { return e.Err }

// Transport 는 POST 한 번이다. 응답을 받으면 (상태, 본문, nil), 아니면 *NotSentError 또는 *AmbiguousError.
type Transport interface {
	Do(ctx context.Context, url string, headers map[string]string, body []byte) (int, []byte, error)
}

// HTTPTransport 는 net/http 구현이다. httptrace 로 "요청을 다 썼는가"를 보고 NotSent / Ambiguous 를 나눈다.
type HTTPTransport struct {
	Client  *http.Client
	Timeout time.Duration // 요청 하나의 제한 시간
}

func (t *HTTPTransport) Do(ctx context.Context, url string, headers map[string]string, body []byte) (int, []byte, error) {
	if t.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.Timeout)
		defer cancel()
	}
	var wrote atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(i httptrace.WroteRequestInfo) {
			if i.Err == nil {
				wrote.Store(true)
			}
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, &NotSentError{err}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	c := t.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		if wrote.Load() {
			return 0, nil, &AmbiguousError{errors.New(errClass(err))}
		}
		return 0, nil, &NotSentError{errors.New(errClass(err))}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, b, nil
}

// errClass 는 오류 종류만 남긴다(URL·헤더가 기록에 섞이지 않게).
func errClass(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "connection error"
}

// Sign 은 HMAC 서명이다.
func Sign(secret, timestamp string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(timestamp + ":"))
	m.Write(body)
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// Payload 는 웹훅 본문이다.
type Payload struct {
	EventType   string            `json:"eventType"`
	IncidentID  string            `json:"incidentId"`
	Action      string            `json:"action"`
	Priority    string            `json:"priority"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Timestamp   string            `json:"timestamp"`
	Service     string            `json:"service"`
	Data        map[string]string `json:"data"`
}

var priority = map[string]string{"critical": "HIGH", "warning": "MEDIUM"} // [가정] 그 밖은 LOW

// Description 은 본문 설명의 재료다. 순서는 Head, 증거 경로, Body 이고, 길면 뒤(Body)부터 잘린다.
type Description struct {
	Head   string // 사건 ID·대상
	Bucket string // 증거 버킷(Collector 설정값)
	Body   string // 안내와 증거 요약. 외부에서 온 문자열(로그·이벤트)이 들어 있다
}

var (
	bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	idRe     = regexp.MustCompile(`^INC-[0-9]+$`)
	prefixRe = regexp.MustCompile(`^incidents/[0-9]{4}/[0-9]{2}/(INC-[0-9]+)/$`)
)

// evidenceURI 는 Ops Agent 가 열 증거 경로다. 버킷 이름에 계정 ID 가 들어 있어 마스킹하면 열 수 없으므로 여기만 예외다.
// 설정값(버킷)과 Collector 가 만든 사건 경로가 정해진 형식일 때만 그대로 쓰고, 아니면 마스킹한다.
func evidenceURI(bucket string, st *incident.State) string {
	uri := "s3://" + bucket + "/" + st.Prefix
	m := prefixRe.FindStringSubmatch(st.Prefix)
	if bucketRe.MatchString(bucket) && idRe.MatchString(st.IncidentID) && m != nil && m[1] == st.IncidentID {
		return uri
	}
	return mask.Text(uri)
}

// Masked 는 기록용 사본이다. 증거 경로의 예외는 Ops Agent 로 보내는 본문에만 적용하고, S3 에 남기는 기록은 모두 마스킹한다.
func (p Payload) Masked() Payload {
	p.Description = mask.Text(p.Description)
	return p
}

// BuildPayload 는 본문을 만든다. action 은 created 만 쓴다(updated·resolved 는 동작 미확인, 중복 조사 위험).
// 증거 경로 한 줄을 뺀 모든 문자열을 마스킹한다. 조각마다 따로 마스킹하므로 요약에 같은 버킷 이름이 있어도 되돌아오지 않는다.
func BuildPayload(st *incident.State, d Description, timestamp string, maxChars int) Payload {
	k := st.Key
	// 라벨이 비정상으로 길어도 경로가 밀려 잘리지 않게 Head 는 1/4 까지만 쓴다
	desc := mask.Cut(d.Head, maxChars/4) + "\nEvidence (S3, masked content): " + evidenceURI(d.Bucket, st) + "\n" + mask.Text(d.Body)
	if utf8.RuneCountInString(desc) > maxChars {
		r := []rune(desc)
		desc = string(r[:maxChars-12]) + "\n…(잘림)"
	}
	p, ok := priority[st.Severity]
	if !ok {
		p = "LOW"
	}
	return Payload{
		EventType:   "incident",
		IncidentID:  st.IncidentID,
		Action:      "created",
		Priority:    p,
		Title:       mask.Text(fmt.Sprintf("[%s] %s: %s/%s (%s/%s)", st.IncidentID, k.FaultClass, k.Namespace, k.Workload, k.Environment, k.Cluster)),
		Description: desc,
		Timestamp:   timestamp,
		Service:     k.Workload,
		Data: map[string]string{"incident_key": st.KeyPath, "s3_prefix": st.Prefix, "fault_class": k.FaultClass,
			"alertname": mask.Text(st.Alertname)},
	}
}

// Encode 는 서명할 본문 바이트다(HTML 이스케이프 없이).
func (p Payload) Encode() []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(p)
	return bytes.TrimRight(buf.Bytes(), "\n")
}

// Attempt 는 시도 기록이다.
type Attempt struct {
	Attempt    int    `json:"attempt"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Outcome 은 조사 시작 결과다.
type Outcome struct {
	Status     string
	Attempts   int
	HTTPStatus int
	Detail     string
	// ResponseID 는 응답 본문의 ID 후보다. 응답 형식이 확인되지 않았으므로(V2) 확정 조사 ID 로 쓰지 않는다.
	ResponseID string
	History    []Attempt
}

// Client 는 웹훅 호출과 재시도 정책이다.
type Client struct {
	URL         secret.Source // 웹훅 URL(Secrets Manager 비밀의 url 필드, D45)
	Secret      secret.Source // 서명(HMAC) 또는 Bearer 비밀(같은 비밀의 secret 필드)
	Auth        string        // hmac | bearer
	Transport   Transport
	MaxAttempts int
	Retry5xx    bool                                             // 기본 false(위 원칙)
	Sleep       func(ctx context.Context, d time.Duration) error // 테스트에서 바꾼다
	Now         func() time.Time
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) headers(body []byte, secret string) map[string]string {
	h := map[string]string{"Content-Type": "application/json"}
	if c.Auth == "bearer" {
		h["Authorization"] = "Bearer " + secret
		return h
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	ts := incident.ISO(now())
	h["x-amzn-event-timestamp"] = ts
	h["x-amzn-event-signature"] = Sign(secret, ts, body)
	return h
}

func snippet(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	return mask.Text(string(bytes.ToValidUTF8(b, []byte("?"))))
}

// Creds 는 한 번의 조사 요청에 쓰는 인증 정보다. 로그·기록에 남기지 않는다.
type Creds struct{ url, secret string }

// Ready 는 인증 정보가 채워졌는지다.
func (c Creds) Ready() bool { return c.url != "" && c.secret != "" }

// Prepare 는 인증 정보를 조회한다. 호출자(pipeline)는 S3 선점 **전에** 부른다:
// 조회에 실패하면 선점하지 않고 요청도 보내지 않으므로, 비밀이 복구된 뒤 같은 사건을 다시 처리해도 중복 조사가 없다.
func (c *Client) Prepare(ctx context.Context) (Creds, error) {
	if c.URL == nil || c.Secret == nil {
		return Creds{}, fmt.Errorf("%w: 웹훅 비밀 설정 없음", secret.ErrUnavailable)
	}
	u, err := c.URL.Get(ctx)
	if err != nil {
		return Creds{}, err
	}
	sec, err := c.Secret.Get(ctx)
	if err != nil {
		return Creds{}, err
	}
	return Creds{url: u, secret: sec}, nil
}

// Trigger 는 조사 시작을 요청한다. 호출자(pipeline)는 Prepare 성공 뒤 S3 선점에 성공한 경우에만 부른다.
func (c *Client) Trigger(ctx context.Context, cr Creds, p Payload) Outcome {
	if !cr.Ready() {
		// 호출 순서가 지켜지면 오지 않는다(Prepare 실패 시 선점하지 않는다). 보내지 않았으므로 요청 미전송으로 남긴다
		return Outcome{Status: StatusFailed, Detail: "웹훅 인증 정보 없음(요청 미전송)",
			History: []Attempt{{Attempt: 1, Error: "not_sent:no credentials"}}}
	}
	url, secret := cr.url, cr.secret
	max := c.MaxAttempts
	if max < 1 {
		max = 3
	}
	body := p.Encode()
	var hist []Attempt
	for attempt := 1; attempt <= max; attempt++ {
		status, resp, err := c.Transport.Do(ctx, url, c.headers(body, secret), body)
		var ns *NotSentError
		var amb *AmbiguousError
		switch {
		case errors.As(err, &ns):
			hist = append(hist, Attempt{Attempt: attempt, Error: "not_sent:" + ns.Err.Error()})
			if attempt < max && c.sleep(ctx, time.Duration(1<<(attempt-1))*time.Second) == nil {
				continue
			}
			return Outcome{Status: StatusFailed, Attempts: attempt, Detail: "연결 실패(요청 미전송): " + ns.Err.Error(), History: hist}
		case errors.As(err, &amb):
			hist = append(hist, Attempt{Attempt: attempt, Error: "ambiguous:" + amb.Err.Error()})
			return Outcome{Status: StatusAmbiguous, Attempts: attempt, Detail: "응답 없음(" + amb.Err.Error() + "). 처리됐을 수 있어 다시 보내지 않는다", History: hist}
		case err != nil:
			hist = append(hist, Attempt{Attempt: attempt, Error: "ambiguous:unknown"})
			return Outcome{Status: StatusAmbiguous, Attempts: attempt, Detail: "알 수 없는 오류. 다시 보내지 않는다", History: hist}
		}
		hist = append(hist, Attempt{Attempt: attempt, HTTPStatus: status})
		switch {
		case status >= 200 && status < 300:
			return Outcome{Status: StatusSent, Attempts: attempt, HTTPStatus: status, Detail: snippet(resp, 500), ResponseID: findID(resp), History: hist}
		case status == http.StatusTooManyRequests || (status >= 500 && c.Retry5xx):
			if attempt < max && c.sleep(ctx, time.Duration(1<<(attempt-1))*time.Second) == nil {
				continue
			}
			if status >= 500 { // 마지막 5xx 도 처리됐을 수 있다
				return Outcome{Status: StatusAmbiguous, Attempts: attempt, HTTPStatus: status, Detail: snippet(resp, 300), History: hist}
			}
			return Outcome{Status: StatusFailed, Attempts: attempt, HTTPStatus: status, Detail: snippet(resp, 300), History: hist}
		case status >= 500:
			return Outcome{Status: StatusAmbiguous, Attempts: attempt, HTTPStatus: status,
				Detail: "서버 오류 응답. 조사가 이미 만들어졌을 수 있어 다시 보내지 않는다: " + snippet(resp, 300), History: hist}
		default:
			return Outcome{Status: StatusRejected, Attempts: attempt, HTTPStatus: status, Detail: snippet(resp, 300), History: hist}
		}
	}
	return Outcome{Status: StatusFailed, Attempts: max, History: hist}
}

// findID 는 응답 본문에서 ID 처럼 보이는 값을 찾는다(후보일 뿐이다).
func findID(resp []byte) string {
	var m map[string]any
	if json.Unmarshal(resp, &m) != nil {
		return ""
	}
	for _, k := range []string{"taskId", "task_id", "investigationId", "id"} {
		if s, ok := m[k].(string); ok && s != "" {
			return mask.Text(s)
		}
	}
	return ""
}
