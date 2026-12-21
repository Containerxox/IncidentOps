// Package notify 는 Slack 사건 스레드(chat.postMessage)와 CloudWatch Logs 요약을 쓴다. 모든 글은 보내기 직전에 마스킹한다.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"

	"github.com/Containerxox/IncidentOps/collector/internal/mask"
	"github.com/Containerxox/IncidentOps/collector/internal/secret"
)

// Slack 은 IncidentOps 봇(chat:write)으로 사건 채널에 쓴다. H1 에서 초대·권한을 확인했다.
// 봇 토큰은 Secrets Manager 에서 직접 읽는다(Bot, D45). 호출자(pipeline)는 Token 으로 먼저 조회한 뒤 선점하고 Post 에 넘긴다.
type Slack struct {
	Bot     secret.Source
	Channel string
	BaseURL string // 기본 https://slack.com/api (테스트에서 바꾼다)
	Client  *http.Client
}

// Token 은 봇 토큰을 조회한다(캐시 5분). 실패하면 오류만 돌려주고 값은 담지 않는다.
func (s *Slack) Token(ctx context.Context) (string, error) {
	if s.Bot == nil {
		return "", fmt.Errorf("%w: Slack 봇 토큰 설정 없음", secret.ErrUnavailable)
	}
	return s.Bot.Get(ctx)
}

// Post 는 글을 올리고 ts 를 돌려준다. threadTS 가 있으면 그 스레드의 답글이다. token 이 비면 요청을 보내지 않는다.
func (s *Slack) Post(ctx context.Context, token, text, threadTS string) (string, error) {
	if token == "" {
		return "", errors.New("slack: 토큰 없음(요청 미전송)")
	}
	body := map[string]string{"channel": s.Channel, "text": mask.Text(text)}
	if threadTS != "" {
		body["thread_ts"] = threadTS
	}
	b, _ := json.Marshal(body)
	base := s.BaseURL
	if base == "" {
		base = "https://slack.com/api"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/chat.postMessage", bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+token)
	c := s.Client
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", errors.New("slack: 요청 실패") // 원인 문자열에 URL·헤더가 섞이지 않게 종류만 남긴다
	}
	defer resp.Body.Close()
	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		TS    string `json:"ts"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out); err != nil {
		return "", fmt.Errorf("slack: HTTP %d 응답 해석 실패", resp.StatusCode)
	}
	if !out.OK {
		return "", fmt.Errorf("slack: %s", out.Error) // not_in_channel, invalid_auth, ratelimited 등
	}
	return out.TS, nil
}

// CloudWatch 는 증거 요약 1건을 로그 이벤트로 쓴다. 로그 그룹·스트림은 TF-IO 가 만든다(Collector 는 PutLogEvents 만).
type CloudWatch struct {
	Client *cloudwatchlogs.Client
	Group  string
	Stream string
}

// Put 은 요약을 마스킹해 기록한다.
func (c *CloudWatch) Put(ctx context.Context, msg map[string]any, at time.Time) error {
	b, err := json.Marshal(mask.Value(msg))
	if err != nil {
		return err
	}
	_, err = c.Client.PutLogEvents(ctx, &cloudwatchlogs.PutLogEventsInput{
		LogGroupName: &c.Group, LogStreamName: &c.Stream,
		LogEvents: []types.InputLogEvent{{Timestamp: aws.Int64(at.UnixMilli()), Message: aws.String(string(b))}},
	})
	if err != nil {
		return errors.New("cloudwatch: PutLogEvents 실패")
	}
	return nil
}
