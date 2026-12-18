package main

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"syscall"
	"testing"
)

func TestNotePeerCredFailureQuietsHangup(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	notePeerCredFailure(fmt.Errorf("LOCAL_PEERPID: %w", syscall.ENOTCONN))
	got := buf.String()
	if strings.Contains(got, "level=WARN") {
		t.Fatalf("hangup logged at WARN: %s", got)
	}
	if !strings.Contains(got, "level=DEBUG") {
		t.Fatalf("hangup log = %q, want DEBUG", got)
	}
	if !strings.Contains(got, "refusing") && !strings.Contains(got, "disconnected") {
		t.Fatalf("hangup log = %q", got)
	}

	buf.Reset()
	notePeerCredFailure(errors.New("LOCAL_PEERCRED: bad file descriptor"))
	got = buf.String()
	if !strings.Contains(got, "level=WARN") || !strings.Contains(got, "refusing connection") {
		t.Fatalf("real failure log = %q", got)
	}
	if strings.Contains(got, "level=DEBUG") {
		t.Fatalf("real failure was debug: %s", got)
	}
}
