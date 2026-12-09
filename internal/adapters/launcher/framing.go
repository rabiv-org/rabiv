// Package launcher implements the fixed-purpose local role control boundary.
package launcher

import (
	"encoding/binary"
	"encoding/json"
	"io"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

func readFrame(r io.Reader, limit uint32, out any) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > limit {
		return monitor.ErrRequest
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return monitor.ErrControl
	}
	if jsoninput.Decode(b, out, true) != nil {
		return monitor.ErrRequest
	}
	return nil
}

func writeFrame(w io.Writer, limit int, value any) error {
	b, err := json.Marshal(value)
	if err != nil || len(b) == 0 || len(b) > limit {
		return monitor.ErrRequest
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(b)))
	if err := writeAll(w, header[:]); err != nil {
		return err
	}
	return writeAll(w, b)
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil || n <= 0 || n > len(b) {
			return monitor.ErrControl
		}
		b = b[n:]
	}
	return nil
}
