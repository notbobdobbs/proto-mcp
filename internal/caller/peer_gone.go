package caller

import (
	"errors"
	"io"
	"strings"
	"syscall"
)

// PeerGone reports a client that hung up before peer credentials
// could be read. The connection is still refused. ENOTCONN is what
// macOS returns from LOCAL_PEERPID when the probe has already closed
// ("socket is not connected"). EOF is the same hangup before the
// handshake. Other credential errors are not this case.
func PeerGone(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENOTCONN) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	return strings.Contains(err.Error(), "socket is not connected")
}
