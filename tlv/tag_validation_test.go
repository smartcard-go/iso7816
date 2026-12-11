package tlv_test

import (
	"testing"

	"github.com/smartcard-go/iso7816/tlv"
)

func TestStructTagValidation(t *testing.T) {
	t.Parallel()
	type dupTag struct {
		A []byte `tlv:"81"`
		B []byte `tlv:"81"`
	}
	type padTag struct {
		A []byte `tlv:"FF"`
	}
	type badMultiByte struct {
		A []byte `tlv:"0102"`
	}
	for name, v := range map[string]any{
		"duplicate tag":      dupTag{},
		"padding 0xFF":       padTag{},
		"invalid multi-byte": badMultiByte{},
	} {
		if _, err := tlv.Marshal(v); err == nil {
			t.Errorf("Marshal(%s) succeeded, want error", name)
		}
	}
}
