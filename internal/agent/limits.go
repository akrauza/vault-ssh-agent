package agent

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
)

const (
	// maxRequest is OpenSSH's AGENT_MAX_LEN. The agent library alone would
	// buffer 16 MiB per connection.
	maxRequest = 256 << 10
	// maxConns bounds the connections served at once on one socket.
	maxConns = 128
)

// requests relays the client's requests, ending at one that is too large.
// It keeps reading while a request is being handled, so gone is called as
// soon as the client disconnects, even with a dialog open for it.
func requests(conn net.Conn, gone func()) *io.PipeReader {
	r, w := io.Pipe()
	go func() {
		defer gone()
		for {
			var length [4]byte
			if _, err := io.ReadFull(conn, length[:]); err != nil {
				w.CloseWithError(err)
				return
			}
			n := binary.BigEndian.Uint32(length[:])
			if n > maxRequest {
				w.CloseWithError(errors.New("agent request too large"))
				return
			}
			frame := make([]byte, 4+n)
			copy(frame, length[:])
			if _, err := io.ReadFull(conn, frame[4:]); err != nil {
				w.CloseWithError(err)
				return
			}
			if _, err := w.Write(frame); err != nil {
				return
			}
		}
	}()
	return r
}
