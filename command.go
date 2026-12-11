package iso7816

import (
	"encoding"
	"errors"
	"fmt"
)

const (
	// MaxNe asks for as many bytes as the card will answer with: up to 256 in
	// a short command, 65536 in an extended one.
	MaxNe = 65536

	maxShortNc    = 255
	maxShortNe    = 256
	maxExtendedNc = 65535
)

var (
	_ encoding.BinaryAppender    = Command{}
	_ encoding.BinaryMarshaler   = Command{}
	_ encoding.BinaryUnmarshaler = (*Command)(nil)
)

// Command is a command APDU. Its encoding is short unless its data or the
// answer it expects need an extended one.
type Command struct {
	CLA, INS, P1, P2 byte

	// Data is the command data, at most 65535 bytes.
	Data []byte

	// Ne is the number of bytes the answer may hold: 0 for none, up to
	// [MaxNe].
	Ne int
}

// Extended reports whether the command needs an extended encoding: more than
// 255 bytes of data, or an answer of more than 256.
func (c Command) Extended() bool { return len(c.Data) > maxShortNc || c.Ne > maxShortNe }

// AppendBinary appends the command's encoding to b, as ISO/IEC 7816-4 lays it
// out: the header, then Lc and the data if there are any, then Le if an answer
// is expected.
func (c Command) AppendBinary(b []byte) ([]byte, error) {
	switch {
	case len(c.Data) > maxExtendedNc:
		return b, fmt.Errorf("iso7816: %d bytes of command data, more than %d", len(c.Data), maxExtendedNc)
	case c.Ne < 0 || c.Ne > MaxNe:
		return b, fmt.Errorf("iso7816: Ne %d is outside 0 to %d", c.Ne, MaxNe)
	}
	b = append(b, c.CLA, c.INS, c.P1, c.P2)
	nc := len(c.Data)
	if !c.Extended() {
		if nc > 0 {
			b = append(b, byte(nc))
			b = append(b, c.Data...)
		}
		if c.Ne > 0 {
			b = append(b, byte(c.Ne)) // 256 is 00
		}
		return b, nil
	}
	// An extended Lc or a lone extended Le begins with a 00 byte; an Le after
	// an extended Lc does not.
	switch {
	case nc > 0:
		b = append(b, 0, byte(nc>>8), byte(nc))
		b = append(b, c.Data...)
		if c.Ne > 0 {
			b = append(b, byte(c.Ne>>8), byte(c.Ne)) // 65536 is 0000
		}
	case c.Ne > 0:
		b = append(b, 0, byte(c.Ne>>8), byte(c.Ne))
	}
	return b, nil
}

// MarshalBinary is the command's encoding.
func (c Command) MarshalBinary() ([]byte, error) { return c.AppendBinary(nil) }

// ErrMalformedCommand is a command APDU that cannot be parsed under ISO/IEC 7816-4.
var ErrMalformedCommand = errors.New("iso7816: malformed command")

// UnmarshalBinary reads a command in any of its encodings. Data aliases b.
func (c *Command) UnmarshalBinary(b []byte) error {
	parsed, err := ParseCommand(b)
	if err != nil {
		return err
	}
	*c = parsed
	return nil
}

// ParseCommand reads a command in any of the encodings ISO/IEC 7816-4 allows,
// as a card does. Data aliases b.
func ParseCommand(b []byte) (Command, error) {
	if len(b) < 4 {
		return Command{}, fmt.Errorf("%w: %d bytes, shorter than a header", ErrMalformedCommand, len(b))
	}
	c := Command{CLA: b[0], INS: b[1], P1: b[2], P2: b[3]}
	body := b[4:]
	switch {
	case len(body) == 0: // no data, no answer
		return c, nil
	case len(body) == 1: // a short Le
		c.Ne = shortLength(body[0])
		return c, nil
	case body[0] != 0: // a short Lc, its data, and perhaps a short Le
		nc := int(body[0])
		switch len(body) {
		case 1 + nc:
			c.Data = body[1:]
		case 2 + nc:
			c.Data, c.Ne = body[1:1+nc], shortLength(body[1+nc])
		default:
			return Command{}, fmt.Errorf("%w: Lc %d does not fit %d bytes", ErrMalformedCommand, nc, len(body))
		}
		return c, nil
	case len(body) == 3: // a lone extended Le
		c.Ne = extendedLength(body[1], body[2])
		return c, nil
	case len(body) > 3: // an extended Lc, its data, and perhaps an extended Le
		nc := int(body[1])<<8 | int(body[2])
		switch {
		case nc == 0:
			return Command{}, fmt.Errorf("%w: an extended Lc of 0", ErrMalformedCommand)
		case len(body) == 3+nc:
			c.Data = body[3:]
		case len(body) == 5+nc:
			c.Data, c.Ne = body[3:3+nc], extendedLength(body[3+nc], body[4+nc])
		default:
			return Command{}, fmt.Errorf("%w: Lc %d does not fit %d bytes", ErrMalformedCommand, nc, len(body))
		}
		return c, nil
	}
	return Command{}, fmt.Errorf("%w: %d bytes after the header", ErrMalformedCommand, len(body))
}

func shortLength(le byte) int {
	if le == 0 {
		return maxShortNe
	}
	return int(le)
}

func extendedLength(hi, lo byte) int {
	if n := int(hi)<<8 | int(lo); n != 0 {
		return n
	}
	return MaxNe
}

// Select is SELECT by DF name: the application whose AID is aid, answering
// with its control information, as far as the card has any.
func Select(aid []byte) Command {
	return Command{INS: 0xA4, P1: 0x04, Data: aid, Ne: maxShortNe}
}

// GetResponse fetches ne more bytes of an answer, after a 61XX status.
func GetResponse(cla byte, ne int) Command {
	return Command{CLA: cla, INS: 0xC0, Ne: ne}
}
