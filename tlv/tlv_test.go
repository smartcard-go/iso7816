package tlv_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/smartcard-go/iso7816/tlv"
)

func unhex(tb testing.TB, s string) []byte {
	tb.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// A PIV GET DATA answer: a certificate container, 53, holding a certificate,
// 70, of 300 bytes, and its compression flag, 71.
func pivCertificate(tb testing.TB) []byte {
	tb.Helper()
	return unhex(tb, "53 82 01 33 70 82 01 2C"+strings.Repeat("AB", 300)+"71 01 00")
}

func TestTags(t *testing.T) {
	for _, tc := range []struct {
		tag         tlv.Tag
		class       tlv.Class
		constructed bool
		str         string
	}{
		{0x4F, tlv.Application, false, "4F"},
		{0x53, tlv.Application, false, "53"},
		{0x7F49, tlv.Application, true, "7F49"},
		{0x5FC105, tlv.Application, false, "5FC105"},
		{0xA1, tlv.ContextSpecific, true, "A1"},
		{0x30, tlv.Universal, true, "30"},
	} {
		if tc.tag.Class() != tc.class || tc.tag.Constructed() != tc.constructed || tc.tag.String() != tc.str {
			t.Errorf("%v: class %v, constructed %v", tc.tag, tc.tag.Class(), tc.tag.Constructed())
		}
	}
}

func TestDecodeAPIVCertificate(t *testing.T) {
	obj, rest, err := tlv.Decode(pivCertificate(t))
	if err != nil || obj.Tag != 0x53 || len(rest) != 0 {
		t.Fatalf("Decode = %v %d bytes, %d left, %v", obj.Tag, len(obj.Value), len(rest), err)
	}
	var tags []tlv.Tag
	for child, err := range obj.Children() {
		if err != nil {
			t.Fatal(err)
		}
		tags = append(tags, child.Tag)
	}
	if fmt.Sprint(tags) != "[70 71]" {
		t.Errorf("children %v, want [70 71]", tags)
	}
	cert, ok := tlv.Find(pivCertificate(t), 0x53, 0x70)
	if !ok || len(cert) != 300 {
		t.Errorf("Find(53, 70) = %d bytes, %v", len(cert), ok)
	}
	if _, ok := tlv.Find(pivCertificate(t), 0x53, 0x72); ok {
		t.Error("Find found a tag that is not there")
	}
}

func TestPaddingIsSkipped(t *testing.T) {
	var tags []tlv.Tag
	for obj, err := range tlv.All(unhex(t, "00 4F 01 AA FFFF 50 00 00")) {
		if err != nil {
			t.Fatal(err)
		}
		tags = append(tags, obj.Tag)
	}
	if fmt.Sprint(tags) != "[4F 50]" {
		t.Errorf("tags %v, want [4F 50]", tags)
	}
}

func TestMalformed(t *testing.T) {
	for name, enc := range map[string]string{
		"value cut short":       "4F 05 01 02",
		"no length":             "4F",
		"tag cut short":         "5F C1",
		"tag of five bytes":     "5F 81 82 83 04 00",
		"indefinite length":     "4F 80 00 00",
		"length of five bytes":  "4F 85 00 00 00 00 01 00",
		"long length cut short": "4F 82 01",
		"nothing but padding":   "00 FF",
	} {
		_, _, err := tlv.Decode(unhex(t, enc))
		if !errors.Is(err, tlv.ErrMalformed) {
			t.Errorf("%s: Decode = %v, want ErrMalformed", name, err)
		}
	}
}

func TestAllStopsAtTheFirstError(t *testing.T) {
	n := 0
	var last error
	for _, err := range tlv.All(unhex(t, "4F 01 AA 50 05 01")) {
		n++
		last = err
	}
	if n != 2 || !errors.Is(last, tlv.ErrMalformed) {
		t.Errorf("%d objects, last error %v; want one object, then the error", n, last)
	}
}

func TestAppend(t *testing.T) {
	got := tlv.AppendConstructed(nil, 0x7F49, func(b []byte) []byte {
		b = tlv.Append(b, 0x86, bytes.Repeat([]byte{0x04}, 65))
		return tlv.Append(b, 0x5FC105, nil)
	})
	want := unhex(t, "7F49 47 86 41"+strings.Repeat("04", 65)+"5FC105 00")
	if !bytes.Equal(got, want) {
		t.Errorf("Append = % X\nwant     % X", got, want)
	}
	for length, prefix := range map[int]string{0x7F: "7F", 0x80: "81 80", 0x100: "82 01 00", 0x10000: "83 01 00 00"} {
		if got := tlv.Append(nil, 0x53, make([]byte, length)); !bytes.HasPrefix(got, unhex(t, "53"+prefix)) {
			t.Errorf("a length of %d is encoded as % X…, want 53 %s", length, got[:min(len(got), 5)], prefix)
		}
	}
}

// What a card answers is not in the program's hands: whatever decodes must
// encode, and decode back to the same objects.
func FuzzDecode(f *testing.F) {
	f.Add(pivCertificate(f))
	f.Add(unhex(f, "7F49 03 86 01 04"))
	f.Add(unhex(f, "00 4F 81 01 AA FF"))
	f.Fuzz(func(t *testing.T, b []byte) {
		var objs []tlv.TLV
		for obj, err := range tlv.All(b) {
			if err != nil {
				return
			}
			objs = append(objs, obj)
		}
		var enc []byte
		for _, obj := range objs {
			enc = tlv.Append(enc, obj.Tag, obj.Value)
		}
		i := 0
		for obj, err := range tlv.All(enc) {
			if err != nil || i >= len(objs) || obj.Tag != objs[i].Tag || !bytes.Equal(obj.Value, objs[i].Value) {
				t.Fatalf("%X decoded as %v, encoded as %X, which decodes differently (%v)", b, objs, enc, err)
			}
			i++
		}
		if i != len(objs) {
			t.Fatalf("%X: %d objects, %d after encoding again", b, len(objs), i)
		}
	})
}

func BenchmarkFind(b *testing.B) {
	cert := pivCertificate(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := tlv.Find(cert, 0x53, 0x71); !ok {
			b.Fatal("not found")
		}
	}
}

func ExampleFind() {
	answer := []byte{0x53, 0x05, 0x70, 0x03, 0x30, 0x01, 0x00}
	cert, ok := tlv.Find(answer, 0x53, 0x70)
	fmt.Printf("% X %v\n", cert, ok)
	// Output: 30 01 00 true
}

func ExampleAll() {
	for obj, err := range tlv.All([]byte{0x4F, 0x01, 0xAA, 0x50, 0x02, 0x50, 0x49}) {
		if err != nil {
			fmt.Println(err)
			return
		}
		fmt.Printf("%v: % X\n", obj.Tag, obj.Value)
	}
	// Output:
	// 4F: AA
	// 50: 50 49
}
