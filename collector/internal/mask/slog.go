package mask

import (
	"context"
	"log/slog"
)

// handler 는 애플리케이션 로그(slog)의 메시지와 문자열 속성을 마스킹한 뒤 다음 Handler 로 넘긴다.
// 오류 메시지에 외부 응답 본문이나 URL 이 섞여도 로그(→ Loki)에 비밀이 남지 않게 한다.
type handler struct{ next slog.Handler }

// NewHandler 는 마스킹 Handler 를 만든다.
func NewHandler(next slog.Handler) slog.Handler { return handler{next} }

func (h handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h handler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, Text(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(attr(a))
		return true
	})
	return h.next.Handle(ctx, out)
}

func (h handler) WithAttrs(as []slog.Attr) slog.Handler {
	m := make([]slog.Attr, len(as))
	for i, a := range as {
		m[i] = attr(a)
	}
	return handler{h.next.WithAttrs(m)}
}

func (h handler) WithGroup(name string) slog.Handler { return handler{h.next.WithGroup(name)} }

func attr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, Text(v.String()))
	case slog.KindGroup:
		g := v.Group()
		m := make([]any, len(g))
		for i, x := range g {
			m[i] = attr(x)
		}
		return slog.Group(a.Key, m...)
	case slog.KindAny:
		if err, ok := v.Any().(error); ok {
			return slog.String(a.Key, Text(err.Error()))
		}
		return slog.String(a.Key, Text(v.String()))
	default:
		return slog.Attr{Key: a.Key, Value: v}
	}
}
