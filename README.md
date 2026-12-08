# iso7816

[![ci](https://github.com/smartcard-go/iso7816/actions/workflows/ci.yaml/badge.svg)](https://github.com/smartcard-go/iso7816/actions/workflows/ci.yaml)
[![Go Reference](https://pkg.go.dev/badge/github.com/smartcard-go/iso7816.svg)](https://pkg.go.dev/github.com/smartcard-go/iso7816)

Commands and responses as ISO/IEC 7816-4 defines them, and the BER-TLV that
answers are made of, for Go. No cgo, no dependencies, and no transport of its
own: it talks to a card through anything that sends bytes and returns the
answer, such as a [`pcsc`](https://github.com/smartcard-go/pcsc) transaction.

```go
import "github.com/smartcard-go/iso7816"
```

It needs Go 1.27, for generic methods.

> **Status:** version 0. The API may still change before v1.

## Use

### Send a command

```go
reply, err := conn.Do(ctx, func(tx *pcsc.Tx) ([]byte, error) {
	ch := iso7816.NewChannel(tx)
	resp, err := ch.Send(ctx, iso7816.Select(aid))
	return resp.Data, err
})
```

A `Command` knows the length of the answer it expects, `Ne`, and encodes
itself short or extended as it must; nobody writes Lc or Le by hand. A
`Channel` puts the answer together:

- an answer that goes on (`61XX`) is fetched with GET RESPONSE until it ends;
- a command the card wants sent again with another length (`6CXX`) is;
- data too long for a short command is chained, unless the card takes extended
  ones: `NewChannel(tx, iso7816.WithExtendedLength())`.

### Return what the answer means

`Do` is a generic method: it sends a command and returns what a parse function
makes of the answer.

```go
cert, err := ch.Do(ctx, getCertificate, func(data []byte) (*x509.Certificate, error) {
	der, ok := tlv.Find(data, 0x53, 0x70)
	if !ok {
		return nil, errors.New("no certificate")
	}
	return x509.ParseCertificate(der)
})
```

### Tell what went wrong

An answer other than `9000` is an error: a `Status`, wrapped in an `*Error`
that names the command. The data a card returned with it, as before
`6282` (end of file), is still in the `Response`.

```go
_, err := ch.Send(ctx, verify)
switch s, _ := errors.AsType[iso7816.Status](err); {
case errors.Is(err, iso7816.ErrVerificationFailed):
	n, _ := s.RetriesLeft() // 63CX
	fmt.Println("wrong PIN,", n, "tries left")
case errors.Is(err, iso7816.ErrAuthenticationBlocked):
	fmt.Println("the PIN is blocked")
}
```

### Read and write BER-TLV

```go
for obj, err := range tlv.All(resp.Data) { // the 00 and FF padding between objects is skipped
	if err != nil { … }
	fmt.Printf("%v: % X\n", obj.Tag, obj.Value)
}

der, ok := tlv.Find(resp.Data, 0x53, 0x70) // 70 inside 53

b := tlv.AppendConstructed(nil, 0x7F49, func(b []byte) []byte {
	return tlv.Append(b, 0x86, point) // multi-byte tags such as 0x5FC105 work as well
})
```

Reading copies nothing: a value aliases the buffer it came from.

### Structs as TLV

`Marshal` and `Unmarshal` map a struct to data objects, as `encoding/asn1` does
for DER, with each field's tag in hex as the standards print it:

```go
type template struct {
	Challenge []byte `tlv:"81,optional"`
	Response  []byte `tlv:"82,optional"` // a non-nil empty slice is "82 00"
}
type authentication struct {
	Template template `tlv:"7C"` // a struct is a constructed object
}

b, err := tlv.Marshal(authentication{Template: template{Challenge: digest, Response: []byte{}}})

var a authentication
err = tlv.Unmarshal(resp.Data, &a) // a missing object that is not optional is tlv.ErrMissing
```

Fields may also be strings, `[N]byte` of a fixed size, unsigned integers
(big-endian, in their size), pointers to structs, and slices of any of these
for an object that repeats. Objects no field names are passed over.

### Test without a card

Record a session against a real card once, then replay it:

```go
rec := iso7816test.NewRecorder(tx, os.Stdout) // prints Exchange literals as it goes
…
card := iso7816test.NewReplay(
	iso7816test.Exchange{Command: "00 A4 04 00 05 A0 00 00 03 08 00", Response: "61 10"},
	iso7816test.Exchange{Command: "00 C0 00 00 10", Response: "… 90 00"},
)
ch := iso7816.NewChannel(card)
…
if err := card.Done(); err != nil { // every exchange used, none out of turn
	t.Error(err)
}
```

## Layout

```
*.go           package iso7816: commands, responses, status words, Channel
tlv            BER-TLV
iso7816test    recorded exchanges, replayed for tests
tools          the code-generation, license and release tools, with a go.mod of their own
```

## Development

```
make generate   # the Status names, with enumer
make vet        # go vet, for each platform
make test       # go test -race
make fuzz       # fuzz each parser of what a card sends back; FUZZTIME=10m for longer
make lint       # golangci-lint
make tidy       # go mod tidy, for the library and for the tools
make release    # tag the next version on main and push it; BUMP=minor to choose
```

The parsers take whatever a card answers, so each is fuzzed: `make fuzz` before
changing one.
