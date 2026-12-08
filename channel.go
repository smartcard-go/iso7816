package iso7816

import (
	"context"
	"fmt"
	"slices"
)

// Transmitter sends one command to a card and returns its answer, status word
// included. A *pcsc.Tx is one.
type Transmitter interface {
	Transmit(ctx context.Context, command []byte) ([]byte, error)
}

// chaining is the CLA bit that says more of the command follows.
const chaining = 0x10

// maxGetResponses bounds how often an answer may say there is more, so that a
// card that always does cannot keep a caller forever.
const maxGetResponses = 256

// Channel sends commands to a card and puts their answers together. It clears
// each command's encoding once the card has answered it, so that a secret in
// its data, such as a PIN, is not left in memory the Channel owns; the
// Command's own Data is the caller's to clear.
type Channel struct {
	t        Transmitter
	extended bool
}

// Option configures [NewChannel].
type Option func(*Channel)

// WithExtendedLength says the card takes extended commands, so long data is
// sent in one command rather than chained, and a long answer asked for in one.
func WithExtendedLength() Option { return func(c *Channel) { c.extended = true } }

// NewChannel is a Channel to the card behind t.
func NewChannel(t Transmitter, opts ...Option) *Channel {
	c := &Channel{t: t}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Send sends cmd and returns the whole answer. Data too long for one short
// command is chained, unless the card takes extended ones; an answer that goes
// on (61XX) is fetched with GET RESPONSE until it ends; and a command the card
// wants sent again with another Ne (6CXX) is.
//
// An answer whose status is not [StatusOK] is returned with an [*Error]: the
// data before such a status, as with [ErrEndOfFile], is still there.
func (c *Channel) Send(ctx context.Context, cmd Command) (Response, error) {
	if !c.extended {
		var err error
		if cmd, err = c.chain(ctx, cmd); err != nil {
			return Response{}, err
		}
		cmd.Ne = min(cmd.Ne, maxShortNe)
	}
	resp, err := c.transmit(ctx, cmd)
	if err != nil {
		return Response{}, err
	}
	if ne, ok := resp.Status.WrongLength(); ok {
		cmd.Ne = ne
		if resp, err = c.transmit(ctx, cmd); err != nil {
			return Response{}, err
		}
	}

	data := slices.Clip(resp.Data) // appending must not write into the transport's buffer
	for range maxGetResponses {
		n, more := resp.Status.MoreData()
		if !more {
			break
		}
		if resp, err = c.transmit(ctx, GetResponse(cmd.CLA&^chaining, n)); err != nil {
			return Response{}, err
		}
		data = append(data, resp.Data...)
	}
	if _, more := resp.Status.MoreData(); more {
		return Response{}, fmt.Errorf("iso7816: INS %02X: the answer was still going after %d GET RESPONSEs", cmd.INS, maxGetResponses)
	}

	resp.Data = data
	if !resp.Status.OK() {
		return resp, &Error{INS: cmd.INS, Status: resp.Status}
	}
	return resp, nil
}

// chain sends all but the last 255 bytes of cmd's data, 255 at a time, in
// commands marked as chained, and returns the command that ends the chain.
func (c *Channel) chain(ctx context.Context, cmd Command) (Command, error) {
	for len(cmd.Data) > maxShortNc {
		link := Command{CLA: cmd.CLA | chaining, INS: cmd.INS, P1: cmd.P1, P2: cmd.P2, Data: cmd.Data[:maxShortNc]}
		resp, err := c.transmit(ctx, link)
		if err != nil {
			return Command{}, err
		}
		if !resp.Status.OK() {
			return Command{}, &Error{INS: cmd.INS, Status: resp.Status}
		}
		cmd.Data = cmd.Data[maxShortNc:]
	}
	return cmd, nil
}

func (c *Channel) transmit(ctx context.Context, cmd Command) (Response, error) {
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	b, err := cmd.MarshalBinary()
	if err != nil {
		return Response{}, err
	}
	answer, err := c.t.Transmit(ctx, b)
	if err != nil {
		// A transport that stopped waiting may still be sending b, so it is
		// left as it is: clearing it could send a different command.
		return Response{}, fmt.Errorf("iso7816: INS %02X: %w", cmd.INS, err)
	}
	clear(b) // it may hold a secret, such as a PIN
	return ParseResponse(answer)
}

// Do sends cmd and returns what parse makes of the answer's data. The result
// of a failed Do is the zero value.
func (c *Channel) Do[T any](ctx context.Context, cmd Command, parse func(data []byte) (T, error)) (T, error) {
	resp, err := c.Send(ctx, cmd)
	if err != nil {
		var zero T
		return zero, err
	}
	return parse(resp.Data)
}
