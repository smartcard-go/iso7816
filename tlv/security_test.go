package tlv_test

import (
	"errors"
	"testing"

	"github.com/smartcard-go/iso7816/tlv"
)

func TestRejectsNonCanonicalMultiByteTag(t *testing.T) {
	for _, raw := range [][]byte{
		{0x1F, 0x80, 0x01, 0x00}, // leading-zero continuation byte
		{0x5F, 0x00, 0x00},       // zero tag number
	} {
		if _, _, err := tlv.Decode(raw); !errors.Is(err, tlv.ErrMalformed) {
			t.Errorf("Decode(%X) = %v, want ErrMalformed", raw, err)
		}
	}
}

func TestUnmarshalDepthLimit(t *testing.T) {
	type node struct {
		Child *node `tlv:"A0,optional"`
	}
	// Build a deeply nested A0 structure exceeding maxUnmarshalDepth (32).
	var raw []byte
	for range 40 {
		raw = tlv.Append(nil, 0xA0, raw)
	}
	var out node
	if err := tlv.Unmarshal(raw, &out); !errors.Is(err, tlv.ErrMalformed) {
		t.Fatalf("Unmarshal(depth 40) = %v, want ErrMalformed", err)
	}
}
