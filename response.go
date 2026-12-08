package iso7816

import (
	"encoding"
	"fmt"
)

var _ encoding.BinaryAppender = Response{}

// Response is a card's answer to a command: its data, and the status word that
// ends it.
type Response struct {
	Data   []byte
	Status Status
}

// ParseResponse reads an answer: data, then the two status bytes. Data aliases b.
func ParseResponse(b []byte) (Response, error) {
	if len(b) < 2 {
		return Response{}, fmt.Errorf("iso7816: an answer of %d bytes has no status word", len(b))
	}
	n := len(b) - 2
	return Response{Data: b[:n], Status: Status(b[n])<<8 | Status(b[n+1])}, nil
}

// AppendBinary appends the answer's encoding to b, as a card would send it.
func (r Response) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, r.Data...)
	return append(b, r.Status.SW1(), r.Status.SW2()), nil
}

// MarshalBinary is the answer's encoding.
func (r Response) MarshalBinary() ([]byte, error) { return r.AppendBinary(nil) }
