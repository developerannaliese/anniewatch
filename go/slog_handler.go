package anniewatch

import (
	"context"
	"log/slog"
)

// SlogHandler implements slog.Handler, forwarding structured log entries to an anniewatch Engine.
type SlogHandler struct {
	engine *Engine
	attrs  []slog.Attr
	groups []string
}

// NewSlogHandler creates a slog.Handler backed by the given Engine.
// If engine is nil, the default global engine is used.
func NewSlogHandler(engine *Engine) *SlogHandler {
	return &SlogHandler{engine: engine}
}

func (h *SlogHandler) Enabled(_ context.Context, _ slog.Level) bool {
	return true
}

func (h *SlogHandler) Handle(_ context.Context, r slog.Record) error {
	level := Info
	switch {
	case r.Level >= slog.LevelError:
		level = Error
	case r.Level >= slog.LevelWarn:
		level = Warn
	case r.Level >= slog.LevelInfo:
		level = Info
	default:
		level = Debug
	}

	ctx := make(Context)
	for _, a := range h.attrs {
		ctx[a.Key] = a.Value.String()
	}
	r.Attrs(func(a slog.Attr) bool {
		ctx[a.Key] = a.Value.String()
		return true
	})

	if h.engine != nil {
		h.engine.Log(level, r.Message, ctx)
	} else {
		Log(level, r.Message, ctx)
	}
	return nil
}

func (h *SlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	newAttrs := make([]slog.Attr, len(h.attrs)+len(attrs))
	copy(newAttrs, h.attrs)
	copy(newAttrs[len(h.attrs):], attrs)
	return &SlogHandler{engine: h.engine, attrs: newAttrs, groups: h.groups}
}

func (h *SlogHandler) WithGroup(name string) slog.Handler {
	newGroups := make([]string, len(h.groups)+1)
	copy(newGroups, h.groups)
	newGroups[len(h.groups)] = name
	return &SlogHandler{engine: h.engine, attrs: h.attrs, groups: newGroups}
}
