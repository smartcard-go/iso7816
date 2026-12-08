package iso7816

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(tb testing.TB, s string) []byte {
	tb.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// Every case of ISO/IEC 7816-4's command encodings, short and extended.
var encodings = []struct {
	name string
	cmd  Command
	enc  string
}{
	{"case 1", Command{CLA: 0x00, INS: 0xA4, P1: 0x01, P2: 0x02}, "00 A4 01 02"},
	{"case 2 short", Command{INS: 0xB0, Ne: 16}, "00 B0 00 00 10"},
	{"case 2 short, Ne 256", Command{INS: 0xB0, Ne: 256}, "00 B0 00 00 00"},
	{"case 3 short", Command{INS: 0xD6, Data: []byte{1, 2, 3}}, "00 D6 00 00 03 01 02 03"},
	{"case 4 short", Command{INS: 0xA4, P1: 0x04, Data: []byte{0xA0, 0x00}, Ne: 256}, "00 A4 04 00 02 A0 00 00"},
	{"case 2 extended", Command{INS: 0xB0, Ne: 257}, "00 B0 00 00 00 01 01"},
	{"case 2 extended, Ne 65536", Command{INS: 0xB0, Ne: MaxNe}, "00 B0 00 00 00 00 00"},
	{"case 3 extended", Command{INS: 0xD6, Data: bytes.Repeat([]byte{7}, 256)}, "00 D6 00 00 00 01 00" + strings.Repeat("07", 256)},
	{"case 4 extended", Command{INS: 0xD6, Data: bytes.Repeat([]byte{7}, 256), Ne: 2}, "00 D6 00 00 00 01 00" + strings.Repeat("07", 256) + "00 02"},
	{"case 4 extended by Ne", Command{INS: 0xCB, Data: []byte{0x5C}, Ne: MaxNe}, "00 CB 00 00 00 00 01 5C 00 00"},
}

func TestCommandEncodings(t *testing.T) {
	for _, tc := range encodings {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.cmd.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if want := unhex(t, tc.enc); !bytes.Equal(got, want) {
				t.Errorf("encoding = % X\nwant       % X", got, want)
			}
			parsed, err := ParseCommand(got)
			if err != nil {
				t.Fatal(err)
			}
			if !equalCommands(parsed, tc.cmd) {
				t.Errorf("parsed back as %+v, want %+v", parsed, tc.cmd)
			}
		})
	}
}

func equalCommands(a, b Command) bool {
	return a.CLA == b.CLA && a.INS == b.INS && a.P1 == b.P1 && a.P2 == b.P2 && bytes.Equal(a.Data, b.Data) && a.Ne == b.Ne
}

func TestAppendBinaryAppends(t *testing.T) {
	got, err := Command{INS: 0xB0, Ne: 1}.AppendBinary([]byte{0xEE})
	if err != nil || !bytes.Equal(got, []byte{0xEE, 0x00, 0xB0, 0x00, 0x00, 0x01}) {
		t.Errorf("AppendBinary = % X, %v", got, err)
	}
}

func TestCommandsThatCannotBeEncoded(t *testing.T) {
	for name, cmd := range map[string]Command{
		"negative Ne":    {Ne: -1},
		"Ne above 65536": {Ne: MaxNe + 1},
		"65536 bytes":    {Data: make([]byte, 65536)},
	} {
		if b, err := cmd.MarshalBinary(); err == nil {
			t.Errorf("%s: encoded as % X", name, b)
		}
	}
}

func TestMalformedCommands(t *testing.T) {
	for name, enc := range map[string]string{
		"short header":            "00 A4 04",
		"Lc beyond the data":      "00 A4 04 00 05 A0",
		"bytes after the Le":      "00 A4 04 00 01 A0 00 00",
		"extended Lc of 0":        "00 A4 04 00 00 00 00 01",
		"six bytes, an empty Lc":  "00 A4 04 00 00 01",
		"extended Lc beyond data": "00 D6 00 00 00 01 00 07",
	} {
		if c, err := ParseCommand(unhex(t, enc)); err == nil {
			t.Errorf("%s: parsed as %+v", name, c)
		}
	}
}

func TestUnmarshalBinary(t *testing.T) {
	var c Command
	if err := c.UnmarshalBinary(unhex(t, "00 A4 04 00 02 A0 00 00")); err != nil || c.INS != 0xA4 || c.Ne != 256 {
		t.Errorf("UnmarshalBinary = %+v, %v", c, err)
	}
	if err := c.UnmarshalBinary([]byte{0}); err == nil {
		t.Error("UnmarshalBinary took a single byte")
	}
}

func TestSelect(t *testing.T) {
	got, err := Select([]byte{0xA0, 0x00, 0x00, 0x03, 0x08}).MarshalBinary()
	if err != nil || !bytes.Equal(got, unhex(t, "00 A4 04 00 05 A0 00 00 03 08 00")) {
		t.Errorf("Select = % X, %v", got, err)
	}
}

// What a card is sent is not in the program's hands, nor what a card is asked
// to parse; whatever parses must encode and parse back to the same command.
func FuzzParseCommand(f *testing.F) {
	for _, tc := range encodings {
		f.Add(unhex(f, tc.enc))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseCommand(b)
		if err != nil {
			return
		}
		enc, err := c.MarshalBinary()
		if err != nil {
			t.Fatalf("parsed %X as %+v, which does not encode: %v", b, c, err)
		}
		again, err := ParseCommand(enc)
		if err != nil || !equalCommands(again, c) {
			t.Fatalf("%X parsed as %+v, encoded as %X, parsed back as %+v (%v)", b, c, enc, again, err)
		}
	})
}

func BenchmarkCommandAppend(b *testing.B) {
	cmd := Select([]byte{0xA0, 0x00, 0x00, 0x03, 0x08})
	buf := make([]byte, 0, 64)
	b.ReportAllocs()
	for b.Loop() {
		var err error
		if buf, err = cmd.AppendBinary(buf[:0]); err != nil {
			b.Fatal(err)
		}
	}
}
