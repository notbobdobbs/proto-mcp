//go:build darwin

package caller

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestPeerCredImmediateCloseIsHangupOrCreds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			accepted <- nil
			return
		}
		accepted <- c
	}()
	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	var srv net.Conn
	select {
	case srv = <-accepted:
	case <-time.After(time.Second):
		t.Fatal("accept did not return")
	}
	if srv == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { _ = srv.Close() })
	_, err = PeerCred(srv)
	if err == nil {
		// The kernel still had the peer identity. Nothing to log.
		return
	}
	if !PeerGone(err) {
		t.Fatalf("immediate close returned %v, want a benign hangup", err)
	}
}
