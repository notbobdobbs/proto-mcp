//go:build darwin

package caller

import (
	"net"
	"os"
	"testing"
	"time"
)

func TestPeerCredImmediateCloseIsHangupOrCreds(t *testing.T) {
	// macOS caps sockaddr_un.sun_path at 104 bytes. t.TempDir()
	// embeds the test name under /var/folders and bind returns
	// EINVAL. A short /tmp name fits, matching shortSockPath.
	path := shortProbeSock(t)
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

func shortProbeSock(t *testing.T) string {
	t.Helper()
	f, err := os.CreateTemp("/tmp", "pg*.sock")
	if err != nil {
		t.Fatal(err)
	}
	p := f.Name()
	_ = f.Close()
	_ = os.Remove(p)
	t.Cleanup(func() { _ = os.Remove(p) })
	return p
}
