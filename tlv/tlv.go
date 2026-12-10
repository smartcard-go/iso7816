// Package tlv reads and writes BER-TLV, the tag, length and value encoding of
// ISO/IEC 8825-1 that smart cards answer in, as ISO/IEC 7816-4 uses it.
//
// Reading walks a buffer with iterators and copies nothing: a [TLV]'s Value
// aliases the buffer it came from. Writing appends to a buffer the caller owns.
// [Marshal] and [Unmarshal] map a struct, a field to a data object, to the
// encoding, as encoding/asn1 does for DER.
package tlv

import (
	"errors"
	"fmt"
	"iter"
	"math"
)

// Tag is a tag as it is encoded, one to four bytes read big-endian: 0x4F, or
// 0x5FC105 for the three bytes 5F C1 05.
type Tag uint32

// Class is the class of a tag, from the top two bits of its first byte.
type Class uint8

const (
	Universal       Class = 0
	Application     Class = 1
	ContextSpecific Class = 2
	Private         Class = 3
)

// first is the tag's first byte, which holds its class and form.
func (t Tag) first() byte {
	for shift := 24; shift > 0; shift -= 8 {
		if b := byte(t >> shift); b != 0 {
			return b
		}
	}
	return byte(t)
}

// Class is the tag's class.
func (t Tag) Class() Class { return Class(t.first() >> 6) }

// Constructed reports whether the tag's value is itself a sequence of TLVs.
func (t Tag) Constructed() bool { return t.first()&0x20 != 0 }

func (t Tag) String() string {
	switch {
	case t > 0xFFFFFF:
		return fmt.Sprintf("%08X", uint32(t))
	case t > 0xFFFF:
		return fmt.Sprintf("%06X", uint32(t))
	case t > 0xFF:
		return fmt.Sprintf("%04X", uint32(t))
	}
	return fmt.Sprintf("%02X", uint32(t))
}

// TLV is one data object: a tag and its value.
type TLV struct {
	Tag   Tag
	Value []byte
}

// Children are the data objects inside a constructed one.
func (t TLV) Children() iter.Seq2[TLV, error] { return All(t.Value) }

// ErrMalformed is the error of every encoding this package cannot read.
var ErrMalformed = errors.New("tlv: malformed")

// Decode reads the data object at the start of b, after any padding, and
// returns it with what follows it. A b of nothing but padding is not one.
func Decode(b []byte) (t TLV, rest []byte, err error) {
	b = skipPadding(b)
	tag, n, err := readTag(b)
	if err != nil {
		return TLV{}, nil, err
	}
	b = b[n:]
	length, n, err := readLength(b)
	if err != nil {
		return TLV{}, nil, fmt.Errorf("%w: tag %v: %w", ErrMalformed, tag, err)
	}
	b = b[n:]
	if length > len(b) {
		return TLV{}, nil, fmt.Errorf("%w: tag %v holds %d bytes, but %d remain", ErrMalformed, tag, length, len(b))
	}
	return TLV{Tag: tag, Value: b[:length:length]}, b[length:], nil
}

// All ranges over the data objects in b, skipping the 00 and FF bytes that
// ISO/IEC 7816-4 allows between them. It ends at the first malformed one,
// yielding the error.
func All(b []byte) iter.Seq2[TLV, error] {
	return func(yield func(TLV, error) bool) {
		for b = skipPadding(b); len(b) > 0; b = skipPadding(b) {
			t, rest, err := Decode(b)
			if err != nil {
				yield(TLV{}, err)
				return
			}
			if !yield(t, nil) {
				return
			}
			b = rest
		}
	}
}

// Find is the value of the data object that path leads to: the first object
// with path[0]'s tag in b, then the first with path[1]'s inside that, and so
// on. It reports false when one is missing or malformed.
func Find(b []byte, path ...Tag) ([]byte, bool) {
	value := b
	for _, want := range path {
		found := false
		for t, err := range All(value) {
			if err != nil {
				return nil, false
			}
			if t.Tag == want {
				value, found = t.Value, true
				break
			}
		}
		if !found {
			return nil, false
		}
	}
	return value, len(path) > 0
}

func skipPadding(b []byte) []byte {
	for len(b) > 0 && (b[0] == 0x00 || b[0] == 0xFF) {
		b = b[1:]
	}
	return b
}

// readTag reads a tag of up to four bytes. A first byte whose low five bits
// are all set says more bytes follow, each with its top bit set but the last.
func readTag(b []byte) (Tag, int, error) {
	if len(b) == 0 {
		return 0, 0, fmt.Errorf("%w: no tag", ErrMalformed)
	}
	tag := Tag(b[0])
	if b[0]&0x1F != 0x1F {
		return tag, 1, nil
	}
	for i := 1; i < len(b); i++ {
		if i == 4 {
			return 0, 0, fmt.Errorf("%w: a tag longer than four bytes", ErrMalformed)
		}
		if i == 1 && b[i]&0x7F == 0 {
			return 0, 0, fmt.Errorf("%w: non-canonical multi-byte tag", ErrMalformed)
		}
		tag = tag<<8 | Tag(b[i])
		if b[i]&0x80 == 0 {
			return tag, i + 1, nil
		}
	}
	return 0, 0, fmt.Errorf("%w: tag %v is cut short", ErrMalformed, tag)
}

// readLength reads a length in its short form, below 0x80, or its long one: 81
// to 84, then that many bytes.
func readLength(b []byte) (length, n int, err error) {
	if len(b) == 0 {
		return 0, 0, errors.New("no length")
	}
	if b[0] < 0x80 {
		return int(b[0]), 1, nil
	}
	n = int(b[0] & 0x7F)
	switch {
	case n == 0:
		return 0, 0, errors.New("an indefinite length, which ISO/IEC 7816-4 does not use")
	case n > 4:
		return 0, 0, fmt.Errorf("a length of %d bytes", n)
	case len(b) < 1+n:
		return 0, 0, errors.New("the length is cut short")
	}
	var long uint64
	for _, x := range b[1 : 1+n] {
		long = long<<8 | uint64(x)
	}
	if long > math.MaxInt {
		return 0, 0, fmt.Errorf("a length of %d", long)
	}
	return int(long), 1 + n, nil
}

// Append appends the data object tag, value to b.
func Append(b []byte, tag Tag, value []byte) []byte {
	b = appendTag(b, tag)
	b = appendLength(b, len(value))
	return append(b, value...)
}

// AppendConstructed appends a constructed data object with the given tag, whose
// value is what children appends to the buffer it is given.
func AppendConstructed(b []byte, tag Tag, children func(b []byte) []byte) []byte {
	value := children(nil)
	return Append(b, tag, value)
}

func appendTag(b []byte, tag Tag) []byte {
	switch {
	case tag > 0xFFFFFF:
		b = append(b, byte(tag>>24))
		fallthrough
	case tag > 0xFFFF:
		b = append(b, byte(tag>>16))
		fallthrough
	case tag > 0xFF:
		b = append(b, byte(tag>>8))
	}
	return append(b, byte(tag))
}

// appendLength appends length in the shortest form.
func appendLength(b []byte, length int) []byte {
	switch {
	case length < 0x80:
		return append(b, byte(length))
	case length <= 0xFF:
		return append(b, 0x81, byte(length))
	case length <= 0xFFFF:
		return append(b, 0x82, byte(length>>8), byte(length))
	case length <= 0xFFFFFF:
		return append(b, 0x83, byte(length>>16), byte(length>>8), byte(length))
	case uint64(length) <= 0xFFFFFFFF:
		return append(b, 0x84, byte(length>>24), byte(length>>16), byte(length>>8), byte(length))
	}
	panic(fmt.Sprintf("tlv: length %d exceeds 4-byte BER-TLV limit", length))
}
