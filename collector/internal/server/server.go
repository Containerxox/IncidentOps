// Package server 는 수신 API 다. POST /v1/alerts (Alertmanager webhook v4), GET /healthz.
//
// 응답 규칙(Alertmanager 는 5xx·timeout 이면 다시 보내고 4xx 면 버린다 [추정, 단계 5 확인]):
//
//	200 상태 기록 완료(같은 요청을 다시 받아도 결과가 같다)
//	400 형식 오류, 401 인증 실패, 411 길이 없음, 413 본문 초과  -> 다시 보내도 소용없다
//	503 저장소 오류·경합·마감 초과                              -> Alertmanager 가 다시 보낸다
//
// 상태 기록만 하고 바로 응답한다. 증거·Slack·웹훅은 작업 큐(Dispatch)가 응답 뒤에 처리한다.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/mask"
)

// Applier 는 알림 반영(incident.Manager)이다.
type Applier interface {
	Apply(ctx context.Context, raws []incident.RawAlert) ([]incident.Event, []string, error)
}

// Handler 는 HTTP 처리기다.
type Handler struct {
	Mgr      Applier
	Token    func() string                 // 기대 토큰(Secret 파일). 비어 있으면 모두 거부한다
	Dispatch func(events []incident.Event) // 기다리지 않아야 한다
	MaxBody  int64
	Deadline time.Duration // 상태 기록 마감(Alertmanager timeout 10s 보다 짧게)
	Log      *slog.Logger
}

func (h *Handler) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/healthz" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case r.URL.Path == "/v1/alerts" && r.Method == http.MethodPost:
		h.alerts(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func (h *Handler) authorized(header string) bool {
	expected := ""
	if h.Token != nil {
		expected = h.Token()
	}
	got, ok := strings.CutPrefix(header, "Bearer ")
	if expected == "" || !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

type webhook struct {
	Version string               `json:"version"`
	Alerts  *[]incident.RawAlert `json:"alerts"`
}

func (h *Handler) alerts(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(r.Header.Get("Authorization")) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	max := h.MaxBody
	if max <= 0 {
		max = 1 << 20
	}
	if r.ContentLength < 0 {
		writeJSON(w, http.StatusLengthRequired, map[string]string{"error": "length required"})
		return
	}
	if r.ContentLength > max {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "body too large"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read failed"})
		return
	}
	var p webhook
	if err := json.Unmarshal(body, &p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if p.Version != "4" || p.Alerts == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not an alertmanager v4 webhook"})
		return
	}
	deadline := h.Deadline
	if deadline <= 0 {
		deadline = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), deadline)
	defer cancel()
	start := time.Now()
	events, skipped, err := h.Mgr.Apply(ctx, *p.Alerts)
	var inv *incident.InvalidError
	switch {
	case errors.As(err, &inv):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": mask.Cut(inv.Error(), 300)})
		return
	case err != nil:
		// 상태 일부가 기록됐을 수 있다. 재전송을 받아도 멱등이라 결과는 같다(timeout 뒤 응답보다 안전)
		h.log().Warn("state store unavailable", "err", mask.Err(err), "elapsed_ms", time.Since(start).Milliseconds())
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "state store unavailable"})
		return
	}
	if h.Dispatch != nil {
		h.Dispatch(events)
	}
	for _, s := range skipped {
		h.log().Info("skipped alert", "reason", s)
	}
	out := struct {
		Events  []incident.Event `json:"events"`
		Skipped int              `json:"skipped"`
	}{events, len(skipped)}
	if out.Events == nil {
		out.Events = []incident.Event{}
	}
	writeJSON(w, http.StatusOK, out)
}

// NewServer 는 시간 제한을 둔 http.Server 다(느린 클라이언트가 연결을 붙잡지 못하게).
func NewServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10,
	}
}
