package caller

import (
	"errors"
	"fmt"
	"io"
	"syscall"
	"testing"
)

func TestPeerGoneIsOnlyAnImmediateHangup(t *testing.T) {
	hangups := []error{
		syscall.ENOTCONN,
		fmt.Errorf("LOCAL_PEERPID: %w", syscall.ENOTCONN),
		errors.New("LOCAL_PEERPID: socket is not connected"),
		io.EOF,
		fmt.Errorf("read handshake: %w", io.ErrUnexpectedEOF),
	}
	for _, err := range hangups {
		if !PeerGone(err) {
			t.Errorf("PeerGone(%v) = false, want true", err)
		}
	}
	real := []error{
		nil,
		errors.New("caller.PeerCred: unsupported on this platform"),
		errors.New("LOCAL_PEERCRED: bad file descriptor"),
		errors.New("LOCAL_PEERCRED: operation not permitted"),
		errors.New("control: broken pipe"),
	}
	for _, err := range real {
		if PeerGone(err) {
			t.Errorf("PeerGone(%v) = true, want false", err)
		}
	}
}
