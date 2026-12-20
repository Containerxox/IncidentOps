package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// Kube 는 읽기 전용 Kubernetes 조회다. Secret·ConfigMap 조회 함수는 일부러 두지 않는다(RBAC 에도 없다).
// 조회한 객체에는 env 같은 민감 필드가 들어 있지만, 증거로 저장되는 것은 summarize* 가 만든 요약 구조체뿐이다.
type Kube interface {
	GetDeployment(ctx context.Context, ns, name string) (*appsv1.Deployment, error) // 없으면 nil, nil
	ListPods(ctx context.Context, ns, labelSelector, fieldSelector string) ([]corev1.Pod, error)
	ListEvents(ctx context.Context, ns, involvedName string) ([]corev1.Event, error)
	PodLog(ctx context.Context, ns, pod, container string, previous bool, tailLines, limitBytes int64) (string, error)
	GetNode(ctx context.Context, name string) (*corev1.Node, error) // 없으면 nil, nil
	GetCustom(ctx context.Context, gvr schema.GroupVersionResource, ns, name string) (*unstructured.Unstructured, error)
	ListCustom(ctx context.Context, gvr schema.GroupVersionResource, ns string) ([]unstructured.Unstructured, error)
}

// CRD 리소스(Go 타입 모듈을 가져오지 않고 dynamic client 로 읽는다)
var (
	GVRApplication  = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}
	GVRScaledObject = schema.GroupVersionResource{Group: "keda.sh", Version: "v1alpha1", Resource: "scaledobjects"}
	GVRNodePool     = schema.GroupVersionResource{Group: "karpenter.sh", Version: "v1", Resource: "nodepools"}
)

// KubeClient 는 client-go 구현이다.
type KubeClient struct {
	Core    kubernetes.Interface
	Dynamic dynamic.Interface
}

func notFound(err error) bool { return apierrors.IsNotFound(err) }

func (k *KubeClient) GetDeployment(ctx context.Context, ns, name string) (*appsv1.Deployment, error) {
	d, err := k.Core.AppsV1().Deployments(ns).Get(ctx, name, metav1.GetOptions{})
	if notFound(err) {
		return nil, nil
	}
	return d, err
}

func (k *KubeClient) ListPods(ctx context.Context, ns, labelSelector, fieldSelector string) ([]corev1.Pod, error) {
	l, err := k.Core.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: labelSelector, FieldSelector: fieldSelector})
	if err != nil {
		return nil, err
	}
	return l.Items, nil
}

func (k *KubeClient) ListEvents(ctx context.Context, ns, involvedName string) ([]corev1.Event, error) {
	l, err := k.Core.CoreV1().Events(ns).List(ctx, metav1.ListOptions{FieldSelector: "involvedObject.name=" + involvedName})
	if err != nil {
		return nil, err
	}
	return l.Items, nil
}

func (k *KubeClient) PodLog(ctx context.Context, ns, pod, container string, previous bool, tail, limit int64) (string, error) {
	rc, err := k.Core.CoreV1().Pods(ns).GetLogs(pod, &corev1.PodLogOptions{Container: container, Previous: previous, TailLines: &tail, LimitBytes: &limit}).Stream(ctx)
	if err != nil {
		if notFound(err) || apierrors.IsBadRequest(err) { // previous 로그가 없으면 400
			return "", nil
		}
		return "", err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, limit))
	return string(b), err
}

func (k *KubeClient) GetNode(ctx context.Context, name string) (*corev1.Node, error) {
	n, err := k.Core.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
	if notFound(err) {
		return nil, nil
	}
	return n, err
}

func (k *KubeClient) GetCustom(ctx context.Context, gvr schema.GroupVersionResource, ns, name string) (*unstructured.Unstructured, error) {
	var u *unstructured.Unstructured
	var err error
	if ns != "" {
		u, err = k.Dynamic.Resource(gvr).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	} else {
		u, err = k.Dynamic.Resource(gvr).Get(ctx, name, metav1.GetOptions{})
	}
	if notFound(err) {
		return nil, nil
	}
	return u, err
}

func (k *KubeClient) ListCustom(ctx context.Context, gvr schema.GroupVersionResource, ns string) ([]unstructured.Unstructured, error) {
	var l *unstructured.UnstructuredList
	var err error
	if ns != "" {
		l, err = k.Dynamic.Resource(gvr).Namespace(ns).List(ctx, metav1.ListOptions{})
	} else {
		l, err = k.Dynamic.Resource(gvr).List(ctx, metav1.ListOptions{})
	}
	if err != nil {
		return nil, err
	}
	return l.Items, nil
}

// Sample 은 Prometheus instant 결과 하나다.
type Sample struct {
	Metric map[string]string `json:"metric"`
	Value  string            `json:"value"`
}

// Series 는 Prometheus range 결과 하나다. Values 는 [unix 초, 값] 쌍이다.
type Series struct {
	Metric map[string]string `json:"metric"`
	Values [][2]any          `json:"values"`
}

// Prom 은 Prometheus HTTP 질의다.
type Prom interface {
	Query(ctx context.Context, expr string) ([]Sample, error)
	QueryRange(ctx context.Context, expr string, start, end time.Time, step time.Duration) ([]Series, error)
}

// Loki 는 Loki 로그 질의다(로그 줄만 돌려준다).
type Loki interface {
	QueryRange(ctx context.Context, logql string, start, end time.Time, limit int) ([]string, error)
}

// SourceError 는 원인 종류만 담는다(URL 의 질의 문자열이 오류에 섞이지 않게).
type SourceError struct{ What string }

func (e *SourceError) Error() string { return e.What }

func getJSON(ctx context.Context, c *http.Client, u string, h map[string]string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return &SourceError{"timeout"}
		}
		return &SourceError{"요청 실패"}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &SourceError{fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out); err != nil {
		return &SourceError{"응답 JSON 오류"}
	}
	return nil
}

// HTTPProm 은 Prometheus /api/v1/query, /api/v1/query_range 구현이다.
type HTTPProm struct {
	BaseURL string
	Client  *http.Client
}

type promResp struct {
	Status    string `json:"status"`
	ErrorType string `json:"errorType"`
	Data      struct {
		Result []struct {
			Metric map[string]string `json:"metric"`
			Value  [2]any            `json:"value"`
			Values [][2]any          `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

func (p *HTTPProm) Query(ctx context.Context, expr string) ([]Sample, error) {
	var r promResp
	if err := getJSON(ctx, p.Client, p.BaseURL+"/api/v1/query?"+url.Values{"query": {expr}}.Encode(), nil, &r); err != nil {
		return nil, err
	}
	if r.Status != "success" {
		return nil, &SourceError{"prometheus: " + r.ErrorType}
	}
	out := make([]Sample, 0, len(r.Data.Result))
	for _, x := range r.Data.Result {
		v, _ := x.Value[1].(string)
		out = append(out, Sample{x.Metric, v})
	}
	return out, nil
}

func (p *HTTPProm) QueryRange(ctx context.Context, expr string, start, end time.Time, step time.Duration) ([]Series, error) {
	q := url.Values{"query": {expr}, "start": {strconv.FormatInt(start.Unix(), 10)}, "end": {strconv.FormatInt(end.Unix(), 10)},
		"step": {strconv.Itoa(int(step.Seconds()))}}
	var r promResp
	if err := getJSON(ctx, p.Client, p.BaseURL+"/api/v1/query_range?"+q.Encode(), nil, &r); err != nil {
		return nil, err
	}
	if r.Status != "success" {
		return nil, &SourceError{"prometheus: " + r.ErrorType}
	}
	out := make([]Series, 0, len(r.Data.Result))
	for _, x := range r.Data.Result {
		out = append(out, Series{x.Metric, x.Values})
	}
	return out, nil
}

// HTTPLoki 는 Loki /loki/api/v1/query_range 구현이다(테넌트 헤더 X-Scope-OrgID).
type HTTPLoki struct {
	BaseURL string
	Tenant  string
	Client  *http.Client
}

func (l *HTTPLoki) QueryRange(ctx context.Context, logql string, start, end time.Time, limit int) ([]string, error) {
	q := url.Values{"query": {logql}, "start": {strconv.FormatInt(start.UnixNano(), 10)}, "end": {strconv.FormatInt(end.UnixNano(), 10)},
		"limit": {strconv.Itoa(limit)}, "direction": {"backward"}}
	var r struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Values [][2]string `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := getJSON(ctx, l.Client, l.BaseURL+"/loki/api/v1/query_range?"+q.Encode(), map[string]string{"X-Scope-OrgID": l.Tenant}, &r); err != nil {
		return nil, err
	}
	if r.Status != "success" {
		return nil, &SourceError{"loki"}
	}
	var lines []string
	for _, s := range r.Data.Result {
		for _, v := range s.Values {
			lines = append(lines, v[1])
		}
	}
	return lines, nil
}
