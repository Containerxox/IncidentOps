package store

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// S3 는 증거 버킷 하나를 쓰는 Store 구현이다.
type S3 struct {
	Client    *s3.Client
	Bucket    string
	OpTimeout time.Duration // 호출 하나의 제한 시간(수신 경로가 Alertmanager timeout 안에 끝나도록 짧게)
}

func (s *S3) ctx(ctx context.Context) (context.Context, context.CancelFunc) {
	t := s.OpTimeout
	if t <= 0 {
		t = 3 * time.Second
	}
	return context.WithTimeout(ctx, t)
}

func statusOf(err error) int {
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		return re.HTTPStatusCode()
	}
	return 0
}

func (s *S3) Get(ctx context.Context, key string) (*Object, error) {
	ctx, cancel := s.ctx(ctx)
	defer cancel()
	out, err := s.Client.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.Bucket, Key: &key})
	if err != nil {
		var nsk *types.NoSuchKey
		if errors.As(err, &nsk) || statusOf(err) == http.StatusNotFound {
			return nil, nil
		}
		return nil, unavailable("get", key, err) // 403 포함
	}
	defer out.Body.Close()
	data, err := io.ReadAll(out.Body)
	if err != nil {
		return nil, unavailable("get", key, err)
	}
	return &Object{Data: data, ETag: aws.ToString(out.ETag)}, nil
}

func (s *S3) Put(ctx context.Context, key string, data []byte, c Cond) (string, error) {
	ctx, cancel := s.ctx(ctx)
	defer cancel()
	in := &s3.PutObjectInput{Bucket: &s.Bucket, Key: &key, Body: bytes.NewReader(data), ContentType: aws.String("application/json")}
	if c.IfNoneMatch {
		in.IfNoneMatch = aws.String("*")
	}
	if c.IfMatch != "" {
		in.IfMatch = aws.String(c.IfMatch)
	}
	out, err := s.Client.PutObject(ctx, in)
	if err != nil {
		switch statusOf(err) {
		case http.StatusPreconditionFailed, http.StatusConflict: // 409 ConditionalRequestConflict: 동시 조건부 쓰기 충돌
			return "", ErrPrecondition
		}
		return "", unavailable("put", key, err)
	}
	return aws.ToString(out.ETag), nil
}

func (s *S3) List(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	p := s3.NewListObjectsV2Paginator(s.Client, &s3.ListObjectsV2Input{Bucket: &s.Bucket, Prefix: &prefix})
	for p.HasMorePages() {
		cctx, cancel := s.ctx(ctx)
		page, err := p.NextPage(cctx)
		cancel()
		if err != nil {
			return nil, unavailable("list", prefix, err)
		}
		for _, o := range page.Contents {
			keys = append(keys, aws.ToString(o.Key))
		}
	}
	return keys, nil
}
