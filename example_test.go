package iso7816_test

import (
	"context"
	"errors"
	"fmt"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/iso7816test"
)

func ExampleChannel_Send() {
	// A real program passes a *pcsc.Tx, or any other Transmitter.
	card := iso7816test.NewReplay(
		iso7816test.Exchange{Command: "00 A4 04 00 05 A0 00 00 03 08 00", Response: "61 03"},
		iso7816test.Exchange{Command: "00 C0 00 00 03", Response: "4F 01 01 90 00"},
	)
	ch := iso7816.NewChannel(card)

	resp, err := ch.Send(context.Background(), iso7816.Select([]byte{0xA0, 0x00, 0x00, 0x03, 0x08}))
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Printf("% X\n", resp.Data)
	// Output: 4F 01 01
}

func ExampleChannel_Do() {
	card := iso7816test.NewReplay(iso7816test.Exchange{Command: "00 CA 01 01 00", Response: "12 34 90 00"})
	ch := iso7816.NewChannel(card)

	serial, err := ch.Do(context.Background(), iso7816.Command{INS: 0xCA, P1: 0x01, P2: 0x01, Ne: 256},
		func(data []byte) (string, error) { return fmt.Sprintf("%X", data), nil })
	fmt.Println(serial, err)
	// Output: 1234 <nil>
}

func ExampleStatus_RetriesLeft() {
	card := iso7816test.NewReplay(iso7816test.Exchange{Command: "00 20 00 80 04 31 32 33 34", Response: "63 C2"})
	ch := iso7816.NewChannel(card)

	_, err := ch.Send(context.Background(), iso7816.Command{INS: 0x20, P2: 0x80, Data: []byte("1234")})
	if s, ok := errors.AsType[iso7816.Status](err); ok {
		if n, failed := s.RetriesLeft(); failed {
			fmt.Println("wrong PIN,", n, "tries left")
		}
	}
	// Output: wrong PIN, 2 tries left
}
