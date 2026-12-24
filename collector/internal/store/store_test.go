package store

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestMemoryConditionalSemantics(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	e1, err := s.Put(ctx, "k", []byte(`{"a":1}`), Cond{IfNoneMatch: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(ctx, "k", []byte(`{"a":2}`), Cond{IfNoneMatch: true}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("이미 있는 키 생성: %v", err)
	}
	e2, err := s.Put(ctx, "k", []byte(`{"a":2}`), Cond{IfMatch: e1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(ctx, "k", []byte(`{"a":3}`), Cond{IfMatch: e1}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("옛 ETag 갱신: %v", err)
	}
	o, _ := s.Get(ctx, "k")
	if string(o.Data) != `{"a":2}` || o.ETag != e2 {
		t.Fatalf("읽은 값 %s %s", o.Data, o.ETag)
	}
	if o, err := s.Get(ctx, "missing"); o != nil || err != nil {
		t.Fatal("없는 키는 (nil, nil)")
	}
}

// fakeS3 는 S3 REST API 의 일부(GetObject, PutObject 조건 헤더, ListObjectsV2)를 흉내 낸다.
// 실제 S3 의 동작이 아니라 "SDK 가 조건 헤더를 보내고, 우리 코드가 상태 코드를 올바르게 분류하는지"를 본다.
type fakeS3 struct {
	mu     sync.Mutex
	objs   map[string]string
	etags  map[string]string
	seq    int
	force  map[string]int // "GET"/"PUT" -> 강제 상태 코드
	header []http.Header  // 받은 PUT 헤더
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/io-test-bucket")
	key := strings.TrimPrefix(path, "/")
	if code := f.force[r.Method]; code != 0 {
		writeErr(w, code)
		return
	}
	switch {
	case r.Method == http.MethodGet && key == "" && r.URL.Query().Get("list-type") == "2":
		prefix := r.URL.Query().Get("prefix")
		var keys []string
		for k := range f.objs {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		type content struct{ Key string }
		_ = xml.NewEncoder(w).Encode(struct {
			XMLName     xml.Name `xml:"ListBucketResult"`
			Contents    []content
			IsTruncated bool
		}{Contents: func() []content {
			var c []content
			for _, k := range keys {
				c = append(c, content{k})
			}
			return c
		}()})
	case r.Method == http.MethodGet:
		v, ok := f.objs[key]
		if !ok {
			writeErr(w, 404)
			return
		}
		w.Header().Set("ETag", f.etags[key])
		_, _ = io.WriteString(w, v)
	case r.Method == http.MethodPut:
		f.header = append(f.header, r.Header.Clone())
		_, exists := f.objs[key]
		if r.Header.Get("If-None-Match") == "*" && exists {
			writeErr(w, 412)
			return
		}
		if m := r.Header.Get("If-Match"); m != "" && (!exists || f.etags[key] != m) {
			writeErr(w, 412)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.seq++
		f.objs[key] = string(b)
		f.etags[key] = fmt.Sprintf(`"etag-%d"`, f.seq)
		w.Header().Set("ETag", f.etags[key])
	default:
		writeErr(w, 400)
	}
}

func writeErr(w http.ResponseWriter, code int) {
	name := map[int]string{403: "AccessDenied", 404: "NoSuchKey", 409: "ConditionalRequestConflict", 412: "PreconditionFailed", 500: "InternalError"}[code]
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(code)
	_, _ = fmt.Fprintf(w, "<Error><Code>%s</Code><Message>x</Message></Error>", name)
}

func newFakeS3(t *testing.T) (*S3, *fakeS3) {
	t.Helper()
	f := &fakeS3{objs: map[string]string{}, etags: map[string]string{}, force: map[string]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c := s3.New(s3.Options{
		Region:                     "ap-northeast-2",
		BaseEndpoint:               aws.String(srv.URL),
		UsePathStyle:               true,
		Credentials:                credentials.NewStaticCredentialsProvider("test", "test", ""),
		RetryMaxAttempts:           1,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
	return &S3{Client: c, Bucket: "io-test-bucket"}, f
}

func TestS3ConditionalWritesAndList(t *testing.T) {
	ctx := context.Background()
	s, f := newFakeS3(t)
	e1, err := s.Put(ctx, "state/x.json", []byte(`{"v":1}`), Cond{IfNoneMatch: true})
	if err != nil || e1 == "" {
		t.Fatalf("생성: %v %q", err, e1)
	}
	if _, err := s.Put(ctx, "state/x.json", []byte(`{"v":2}`), Cond{IfNoneMatch: true}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("412 -> ErrPrecondition: %v", err)
	}
	if _, err := s.Put(ctx, "state/x.json", []byte(`{"v":2}`), Cond{IfMatch: e1}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(ctx, "state/x.json", []byte(`{"v":3}`), Cond{IfMatch: e1}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("옛 ETag: %v", err)
	}
	o, err := s.Get(ctx, "state/x.json")
	if err != nil || string(o.Data) != `{"v":2}` {
		t.Fatalf("읽기: %v %v", err, o)
	}
	if o, err := s.Get(ctx, "state/none.json"); o != nil || err != nil {
		t.Fatalf("404 -> 없음: %v %v", o, err)
	}
	keys, err := s.List(ctx, "state/")
	if err != nil || len(keys) != 1 || keys[0] != "state/x.json" {
		t.Fatalf("목록: %v %v", keys, err)
	}
	if f.header[0].Get("If-None-Match") != "*" || f.header[2].Get("If-Match") != e1 {
		t.Fatalf("조건 헤더가 전송되지 않았다: %v", f.header)
	}
}

func TestS3StatusClassification(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		method string
		code   int
		want   error // nil 이면 Get 이 (nil, nil)
	}{
		{"GET", 403, ErrUnavailable}, // ListBucket 이 없으면 없는 키도 403: 없음으로 보면 안 된다
		{"GET", 404, nil},
		{"GET", 500, ErrUnavailable},
		{"PUT", 409, ErrPrecondition}, // ConditionalRequestConflict
		{"PUT", 412, ErrPrecondition},
		{"PUT", 403, ErrUnavailable},
		{"PUT", 500, ErrUnavailable},
	}
	for _, c := range cases {
		s, f := newFakeS3(t)
		f.force[c.method] = c.code
		var err error
		if c.method == "GET" {
			var o *Object
			o, err = s.Get(ctx, "state/x.json")
			if c.want == nil && (o != nil || err != nil) {
				t.Errorf("GET %d: (nil, nil) 이어야 한다: %v %v", c.code, o, err)
				continue
			}
		} else {
			_, err = s.Put(ctx, "k", []byte("{}"), Cond{IfNoneMatch: true})
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s %d: %v, want %v", c.method, c.code, err, c.want)
		}
	}
}
