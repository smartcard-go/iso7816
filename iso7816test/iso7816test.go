// Package iso7816test replays a card's side of recorded exchanges, for testing
// code that talks to a card through an [iso7816.Transmitter] without one.
//
// Record a session once, against a real card, with [Recorder]; it writes the
// exchanges as Go source for [NewReplay]:
//
//	rec := iso7816test.NewRecorder(tx, os.Stdout)
//	… run the code against iso7816.NewChannel(rec) …
//
// then replay them in the test:
//
//	card := iso7816test.NewReplay(
//		iso7816test.Exchange{Command: "00 A4 04 00 05 A0 00 00 03 08 00", Response: "61 10"},
//		…
//	)
//	t.Cleanup(func() {
//		if err := card.Done(); err != nil {
//			t.Error(err)
//		}
//	})
package iso7816test

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/smartcard-go/iso7816"
)

// Exchange is one command and the card's answer to it, in hex. Spaces are
// ignored, so they can be grouped as the APDU's fields are.
type Exchange struct {
	Command  string
	Response string
}

var _ iso7816.Transmitter = (*Replay)(nil)

// Replay is a card that gives the answers of a script of exchanges, as long as
// it is sent their commands in order. It is safe for concurrent use.
type Replay struct {
	mu        sync.Mutex
	exchanges []Exchange
	next      int
	failed    error
}

// NewReplay is a card that will replay exchanges, in order.
func NewReplay(exchanges ...Exchange) *Replay { return &Replay{exchanges: exchanges} }

// Transmit answers command with the next exchange's response, if command is
// that exchange's. Any other command is an error, and so is every one after it.
func (r *Replay) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed != nil {
		return nil, r.failed
	}
	if r.next == len(r.exchanges) {
		r.failed = fmt.Errorf("iso7816test: command %X after the %d exchanges of the script", command, len(r.exchanges))
		return nil, r.failed
	}
	e := r.exchanges[r.next]
	want, err := decodeHex(e.Command)
	if err != nil {
		r.failed = fmt.Errorf("iso7816test: exchange %d: command: %w", r.next, err)
		return nil, r.failed
	}
	if !bytes.Equal(command, want) {
		r.failed = fmt.Errorf("iso7816test: exchange %d: command %X, want %X", r.next, command, want)
		return nil, r.failed
	}
	answer, err := decodeHex(e.Response)
	if err != nil {
		r.failed = fmt.Errorf("iso7816test: exchange %d: response: %w", r.next, err)
		return nil, r.failed
	}
	r.next++
	return answer, nil
}

// Done reports whether the script was followed to its end: every exchange used,
// and no command out of turn.
func (r *Replay) Done() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.failed != nil:
		return r.failed
	case r.next < len(r.exchanges):
		return fmt.Errorf("iso7816test: %d of the %d exchanges were never sent", len(r.exchanges)-r.next, len(r.exchanges))
	}
	return nil
}

func decodeHex(s string) ([]byte, error) {
	return hex.DecodeString(strings.Join(strings.Fields(s), ""))
}

var _ iso7816.Transmitter = (*Recorder)(nil)

// Recorder passes commands to a card and writes each exchange to w as an
// [Exchange] literal, ready to paste into a test.
type Recorder struct {
	t iso7816.Transmitter

	mu  sync.Mutex
	w   io.Writer
	err error
}

// NewRecorder records the exchanges with the card behind t to w.
func NewRecorder(t iso7816.Transmitter, w io.Writer) *Recorder { return &Recorder{t: t, w: w} }

// Transmit sends command to the card and records the exchange. A failure of the
// card is not recorded, since a Replay cannot give it.
func (r *Recorder) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	answer, err := r.t.Transmit(ctx, command)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, werr := fmt.Fprintf(r.w, "{Command: %q, Response: %q},\n", spaced(command), spaced(answer)); werr != nil && r.err == nil {
		r.err = werr
	}
	return answer, nil
}

// Err is the first failure to write the record.
func (r *Recorder) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

func spaced(b []byte) string { return fmt.Sprintf("% X", b) }
