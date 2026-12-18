package main

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestRemoteDoorReloadMessageSaysClosed(t *testing.T) {
	closed := remoteDoorReloadMessage(false)
	if !strings.Contains(closed, "remote door reload failed") ||
		!strings.Contains(closed, "closed") ||
		!strings.Contains(closed, "disabled") {
		t.Fatalf("closed message = %q", closed)
	}
	if strings.Contains(remoteDoorReloadMessage(true), "closed") {
		t.Fatal("a listener that is still up was described as closed")
	}
}

func TestWarnDoorReloadLogsClosedAtWarn(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	warnDoorReload(errors.New("http.yaml is not usable: bad yaml"), false)
	got := buf.String()
	if !strings.Contains(got, "level=WARN") {
		t.Fatalf("log = %q, want WARN", got)
	}
	if !strings.Contains(got, "closed") || !strings.Contains(got, "disabled") {
		t.Fatalf("log = %q, want the door described as closed", got)
	}
	if strings.Contains(got, "bad yaml") && strings.Contains(got, "token") {
		t.Fatal("log included unexpected detail")
	}
}
