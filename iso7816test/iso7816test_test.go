package iso7816test_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/iso7816test"
)

func TestReplayMatchesScriptAndDone(t *testing.T) {
	t.Parallel()
	r := iso7816test.NewReplay(
		iso7816test.Exchange{Command: "00 A4 04 00 05 A0 00 00 03 08 00", Response: "61 04 90 00"},
	)
	got, err := r.Transmit(t.Context(), []byte{0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00})
	if err != nil {
		t.Fatalf("Transmit: %v", err)
	}
	if !bytes.Equal(got, []byte{0x61, 0x04, 0x90, 0x00}) {
		t.Fatalf("got %X, want 61049000", got)
	}
	if err := r.Done(); err != nil {
		t.Fatalf("Done: %v", err)
	}
	// Extra command past end of script must fail and persist failure in Done.
	if _, err := r.Transmit(t.Context(), []byte{0x00, 0x00, 0x00, 0x00}); err == nil {
		t.Fatal("expected error past end of script")
	}
	if err := r.Done(); err == nil {
		t.Fatal("Done returned nil after extra command")
	}
}

func TestReplayErrors(t *testing.T) {
	t.Parallel()
	t.Run("incomplete", func(t *testing.T) {
		t.Parallel()
		r := iso7816test.NewReplay(iso7816test.Exchange{Command: "00 00 00 00", Response: "90 00"})
		if err := r.Done(); err == nil {
			t.Fatal("Done returned nil with unused exchanges")
		}
	})
	t.Run("mismatch", func(t *testing.T) {
		t.Parallel()
		r := iso7816test.NewReplay(iso7816test.Exchange{Command: "00 00 00 00", Response: "90 00"})
		if _, err := r.Transmit(t.Context(), []byte{0x00, 0x01, 0x00, 0x00}); err == nil {
			t.Fatal("expected mismatch error")
		}
	})
	t.Run("canceled", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		r := iso7816test.NewReplay(iso7816test.Exchange{Command: "00 00 00 00", Response: "90 00"})
		if _, err := r.Transmit(ctx, []byte{0x00, 0x00, 0x00, 0x00}); !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	})
}

func TestRecorderWritesExchanges(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	inner := iso7816test.NewReplay(
		iso7816test.Exchange{Command: "00 A4 04 00", Response: "90 00"},
	)
	rec := iso7816test.NewRecorder(inner, &buf)
	ch := iso7816.NewChannel(rec)
	if _, err := ch.Send(t.Context(), iso7816.Command{INS: 0xA4, P1: 0x04}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if err := rec.Err(); err != nil {
		t.Fatalf("Recorder.Err: %v", err)
	}
	want := `{Command: "00 A4 04 00", Response: "90 00"},`
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("recorded %q, want substring %q", buf.String(), want)
	}
}
