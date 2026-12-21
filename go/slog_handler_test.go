package anniewatch

import (
	"log/slog"
	"testing"
)

func TestSlogHandler(t *testing.T) {
	e := NewEngine(Config{})
	handler := NewSlogHandler(e)
	logger := slog.New(handler)

	logger.Info("started")
	logger.Error("db timeout", "host", "db-01")
	logger.Warn("slow query")

	if e.Total() != 3 {
		t.Errorf("expected 3 entries, got %d", e.Total())
	}
	if e.ErrorCount() != 1 {
		t.Errorf("expected 1 error, got %d", e.ErrorCount())
	}
}

func TestSlogHandlerWithAttrs(t *testing.T) {
	e := NewEngine(Config{})
	handler := NewSlogHandler(e)
	logger := slog.New(handler.WithAttrs([]slog.Attr{slog.String("service", "api")}))

	logger.Error("failed")

	errors := e.Errors(600)
	if len(errors) != 1 {
		t.Fatalf("expected 1 error, got %d", len(errors))
	}
	if errors[0].Ctx["service"] != "api" {
		t.Errorf("expected service=api in context, got %v", errors[0].Ctx)
	}
}
