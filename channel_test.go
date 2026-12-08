package iso7816_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/iso7816test"
)

// card is a Replay of exchanges that fails the test unless every one is used.
func card(t *testing.T, exchanges ...iso7816test.Exchange) *iso7816test.Replay {
	t.Helper()
	r := iso7816test.NewReplay(exchanges...)
	t.Cleanup(func() {
		if err := r.Done(); err != nil {
			t.Error(err)
		}
	})
	return r
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var selectPIV = iso7816.Select([]byte{0xA0, 0x00, 0x00, 0x03, 0x08})

func TestSendReturnsTheAnswer(t *testing.T) {
	ch := iso7816.NewChannel(card(t, iso7816test.Exchange{Command: "00 A4 04 00 05 A0 00 00 03 08 00", Response: "61 11 90 00"}))
	resp, err := ch.Send(t.Context(), selectPIV)
	if err != nil || !bytes.Equal(resp.Data, []byte{0x61, 0x11}) || resp.Status != iso7816.StatusOK {
		t.Errorf("Send = %+v, %v", resp, err)
	}
}

func TestALongAnswerIsFetchedWithGetResponse(t *testing.T) {
	ch := iso7816.NewChannel(card(t,
		iso7816test.Exchange{Command: "00 CB 3F FF 05 5C 03 5F C1 05 00", Response: "01 02 61 02"},
		iso7816test.Exchange{Command: "00 C0 00 00 02", Response: "03 04 61 00"},
		iso7816test.Exchange{Command: "00 C0 00 00 00", Response: "05 90 00"},
	))
	resp, err := ch.Send(t.Context(), iso7816.Command{INS: 0xCB, P1: 0x3F, P2: 0xFF, Data: unhex(t, "5C 03 5F C1 05"), Ne: iso7816.MaxNe})
	if err != nil || !bytes.Equal(resp.Data, []byte{1, 2, 3, 4, 5}) {
		t.Errorf("Send = % X, %v; want the three parts joined", resp.Data, err)
	}
}

func TestACommandIsSentAgainWithTheLengthTheCardAsksFor(t *testing.T) {
	ch := iso7816.NewChannel(card(t,
		iso7816test.Exchange{Command: "00 B0 00 00 10", Response: "6C 04"},
		iso7816test.Exchange{Command: "00 B0 00 00 04", Response: "AA BB CC DD 90 00"},
	))
	resp, err := ch.Send(t.Context(), iso7816.Command{INS: 0xB0, Ne: 16})
	if err != nil || len(resp.Data) != 4 {
		t.Errorf("Send = % X, %v", resp.Data, err)
	}
}

func TestLongDataIsChainedWithoutExtendedLengths(t *testing.T) {
	data := bytes.Repeat([]byte{0x07}, 300)
	ch := iso7816.NewChannel(card(t,
		iso7816test.Exchange{Command: "10 DB 3FFF FF" + strings.Repeat("07", 255), Response: "90 00"},
		iso7816test.Exchange{Command: "00 DB 3F FF 2D" + strings.Repeat("07", 45), Response: "90 00"},
	))
	if _, err := ch.Send(t.Context(), iso7816.Command{INS: 0xDB, P1: 0x3F, P2: 0xFF, Data: data}); err != nil {
		t.Fatal(err)
	}
}

func TestExtendedLengthsSendLongDataAtOnce(t *testing.T) {
	data := bytes.Repeat([]byte{0x07}, 300)
	ch := iso7816.NewChannel(card(t,
		iso7816test.Exchange{Command: "00 DB 3F FF 00 01 2C" + strings.Repeat("07", 300), Response: "90 00"},
	), iso7816.WithExtendedLength())
	if _, err := ch.Send(t.Context(), iso7816.Command{INS: 0xDB, P1: 0x3F, P2: 0xFF, Data: data}); err != nil {
		t.Fatal(err)
	}
}

func TestAFailedChainLinkStopsTheChain(t *testing.T) {
	ch := iso7816.NewChannel(card(t,
		iso7816test.Exchange{Command: "10 DB 3FFF FF" + strings.Repeat("07", 255), Response: "6A 84"},
	))
	_, err := ch.Send(t.Context(), iso7816.Command{INS: 0xDB, P1: 0x3F, P2: 0xFF, Data: bytes.Repeat([]byte{0x07}, 300)})
	if !errors.Is(err, iso7816.ErrNotEnoughMemory) {
		t.Errorf("Send = %v, want ErrNotEnoughMemory", err)
	}
}

func TestAStatusErrorKeepsTheData(t *testing.T) {
	ch := iso7816.NewChannel(card(t, iso7816test.Exchange{Command: "00 B0 00 00 08", Response: "01 02 62 82"}))
	resp, err := ch.Send(t.Context(), iso7816.Command{INS: 0xB0, Ne: 8})
	if !errors.Is(err, iso7816.ErrEndOfFile) {
		t.Fatalf("Send = %v, want ErrEndOfFile", err)
	}
	if e, ok := errors.AsType[*iso7816.Error](err); !ok || e.INS != 0xB0 {
		t.Errorf("the error %v does not name INS B0", err)
	}
	if !bytes.Equal(resp.Data, []byte{1, 2}) {
		t.Errorf("the data before the status was lost: % X", resp.Data)
	}
}

func TestAWrongPINSaysHowManyTriesRemain(t *testing.T) {
	ch := iso7816.NewChannel(card(t, iso7816test.Exchange{Command: "00 20 00 80 08 31323334 FFFFFFFF", Response: "63 C2"}))
	_, err := ch.Send(t.Context(), iso7816.Command{INS: 0x20, P2: 0x80, Data: unhex(t, "31323334 FFFFFFFF")})
	s, ok := errors.AsType[iso7816.Status](err)
	if n, left := s.RetriesLeft(); !ok || !left || n != 2 || !errors.Is(err, iso7816.ErrVerificationFailed) {
		t.Errorf("Send = %v; want a failed verification with 2 tries left", err)
	}
}

func TestAnAnswerThatNeverEndsIsAnError(t *testing.T) {
	exchanges := make([]iso7816test.Exchange, 0, 257)
	exchanges = append(exchanges, iso7816test.Exchange{Command: "00 B0 00 00 01", Response: "61 01"})
	for range 256 {
		exchanges = append(exchanges, iso7816test.Exchange{Command: "00 C0 00 00 01", Response: "00 61 01"})
	}
	ch := iso7816.NewChannel(card(t, exchanges...))
	if _, err := ch.Send(t.Context(), iso7816.Command{INS: 0xB0, Ne: 1}); err == nil {
		t.Error("an answer that always went on was accepted")
	}
}

var errUnplugged = errors.New("unplugged")

type broken struct{}

func (broken) Transmit(context.Context, []byte) ([]byte, error) { return nil, errUnplugged }

func TestATransportFailureIsPassedOn(t *testing.T) {
	_, err := iso7816.NewChannel(broken{}).Send(t.Context(), selectPIV)
	if !errors.Is(err, errUnplugged) {
		t.Errorf("Send = %v, want the transport's error", err)
	}
}

func TestACancelledContextSendsNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := iso7816.NewChannel(card(t)).Send(ctx, selectPIV); !errors.Is(err, context.Canceled) {
		t.Errorf("Send = %v, want context.Canceled", err)
	}
}

// keeper is a transport that keeps every command it is sent, and fails if told
// to.
type keeper struct {
	sent [][]byte
	fail error
}

func (k *keeper) Transmit(_ context.Context, command []byte) ([]byte, error) {
	k.sent = append(k.sent, command)
	if k.fail != nil {
		return nil, k.fail
	}
	return []byte{0x90, 0x00}, nil
}

func TestACommandsEncodingIsClearedOnceAnswered(t *testing.T) {
	k := &keeper{}
	pin := []byte("12345678")
	if _, err := iso7816.NewChannel(k).Send(t.Context(), iso7816.Command{INS: 0x20, P2: 0x80, Data: pin}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.sent[0], make([]byte, len(k.sent[0]))) {
		t.Errorf("the encoded command was left as % X", k.sent[0])
	}
	if string(pin) != "12345678" {
		t.Error("the caller's data was cleared too")
	}
}

func TestACommandStillInFlightIsNotCleared(t *testing.T) {
	k := &keeper{fail: errUnplugged}
	if _, err := iso7816.NewChannel(k).Send(t.Context(), iso7816.Command{INS: 0x20, P2: 0x80, Data: []byte("12345678")}); err == nil {
		t.Fatal("a failed transmit was not an error")
	}
	if bytes.Equal(k.sent[0], make([]byte, len(k.sent[0]))) {
		t.Error("a command the transport may still be sending was cleared")
	}
}

func TestDoParsesTheAnswer(t *testing.T) {
	ch := iso7816.NewChannel(card(t, iso7816test.Exchange{Command: "00 A4 04 00 05 A0 00 00 03 08 00", Response: "4F 03 01 02 03 90 00"}))
	n, err := ch.Do(t.Context(), selectPIV, func(data []byte) (int, error) { return len(data), nil })
	if err != nil || n != 5 {
		t.Errorf("Do = %d, %v", n, err)
	}
}

func TestAFailedDoIsTheZeroValue(t *testing.T) {
	ch := iso7816.NewChannel(card(t, iso7816test.Exchange{Command: "00 A4 04 00 05 A0 00 00 03 08 00", Response: "6A 82"}))
	n, err := ch.Do(t.Context(), selectPIV, func(data []byte) (int, error) { return 7, nil })
	if !errors.Is(err, iso7816.ErrFileNotFound) || n != 0 {
		t.Errorf("Do = %d, %v; want 0 and ErrFileNotFound", n, err)
	}
}

func TestAReplayRefusesACommandOutOfTurn(t *testing.T) {
	r := iso7816test.NewReplay(iso7816test.Exchange{Command: "00 A4 04 00 00", Response: "90 00"})
	if _, err := r.Transmit(t.Context(), []byte{0x00, 0xB0, 0x00, 0x00}); err == nil {
		t.Fatal("a command out of turn was answered")
	}
	if r.Done() == nil {
		t.Error("Done accepted a script that was not followed")
	}
}

func TestARecorderWritesExchangesForAReplay(t *testing.T) {
	var out bytes.Buffer
	rec := iso7816test.NewRecorder(iso7816test.NewReplay(iso7816test.Exchange{Command: "00A4040000", Response: "9000"}), &out)
	if _, err := rec.Transmit(t.Context(), []byte{0x00, 0xA4, 0x04, 0x00, 0x00}); err != nil {
		t.Fatal(err)
	}
	if want := `{Command: "00 A4 04 00 00", Response: "90 00"},` + "\n"; out.String() != want || rec.Err() != nil {
		t.Errorf("recorded %q (%v), want %q", out.String(), rec.Err(), want)
	}
}
