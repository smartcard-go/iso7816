// Package iso7816 speaks to a smart card in the commands and responses of
// ISO/IEC 7816-4, over any transport that moves bytes to a card and back.
//
//	ch := iso7816.NewChannel(tx) // tx is a *pcsc.Tx, or anything else with Transmit
//	resp, err := ch.Send(ctx, iso7816.Select(aid))
//
// A [Command] knows the length of the answer it expects and encodes itself,
// short or extended as it must. A [Channel] sends it, fetching the rest of a
// long answer, resending with the length a card asks for, and chaining data too
// long for one command. A card's answer other than 9000 is an error: a [Status],
// such as [ErrFileNotFound], wrapped in an [*Error] that names the command.
//
// Package [github.com/smartcard-go/iso7816/tlv] reads and writes the BER-TLV
// that answers are made of, and package
// [github.com/smartcard-go/iso7816/iso7816test] replays recorded exchanges for
// tests.
package iso7816
