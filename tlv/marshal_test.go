package tlv_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/smartcard-go/iso7816/tlv"
)

// The dynamic authentication template of SP 800-73-5 part 2, table 7.
type authentication struct {
	Template template `tlv:"7C"`
}

type template struct {
	Witness        []byte `tlv:"80,optional"`
	Challenge      []byte `tlv:"81,optional"`
	Response       []byte `tlv:"82,optional"`
	Exponentiation []byte `tlv:"85,optional"`
}

func TestMarshalAConstructedObject(t *testing.T) {
	b, err := tlv.Marshal(authentication{Template: template{Response: []byte{}, Challenge: []byte{1, 2, 3}}})
	if err != nil {
		t.Fatal(err)
	}
	// Fields in their order: 81 before 82; the empty response asks for one.
	if want := unhex(t, "7C 07 81 03 010203 82 00"); !bytes.Equal(b, want) {
		t.Errorf("Marshal = % X, want % X", b, want)
	}
}

func TestUnmarshalAConstructedObject(t *testing.T) {
	var a authentication
	if err := tlv.Unmarshal(unhex(t, "7C 06 82 04 DEADBEEF"), &a); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Template.Response, []byte{0xDE, 0xAD, 0xBE, 0xEF}) || a.Template.Challenge != nil {
		t.Errorf("Unmarshal = %+v", a)
	}
}

type algorithm uint8

// The cryptographic algorithms template a PIV application lists in.
type algorithms struct {
	Algorithms []algorithm `tlv:"80"`
	Object     [1]byte     `tlv:"06"`
}

type application struct {
	AID        []byte      `tlv:"4F"`
	Authority  *authority  `tlv:"79,optional"`
	Algorithms *algorithms `tlv:"AC,optional"`
	Label      string      `tlv:"50,optional"`
	Version    uint16      `tlv:"5F50,optional"`
}

type authority struct {
	AID []byte `tlv:"4F"`
}

func TestRoundTrip(t *testing.T) {
	in := application{
		AID:        []byte{0x00, 0x00, 0x10, 0x00, 0x01, 0x00},
		Authority:  &authority{AID: []byte{0xA0, 0x00, 0x00, 0x03, 0x08}},
		Algorithms: &algorithms{Algorithms: []algorithm{0x07, 0x11}},
		Label:      "PIV",
		Version:    0x0102,
	}
	b, err := tlv.Marshal(&in)
	if err != nil {
		t.Fatal(err)
	}
	want := unhex(t, "4F 06 000010000100 79 07 4F 05 A000000308 AC 09 80 01 07 80 01 11 06 01 00 50 03 504956 5F50 02 0102")
	if !bytes.Equal(b, want) {
		t.Fatalf("Marshal =\n% X, want\n% X", b, want)
	}
	var out application
	if err := tlv.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Label != "PIV" || out.Version != 0x0102 || len(out.Algorithms.Algorithms) != 2 || out.Algorithms.Algorithms[1] != 0x11 || !bytes.Equal(out.Authority.AID, in.Authority.AID) {
		t.Errorf("Unmarshal = %+v", out)
	}
}

func TestOptionalObjectsMayBeMissing(t *testing.T) {
	var a application
	if err := tlv.Unmarshal(unhex(t, "4F 01 01"), &a); err != nil {
		t.Fatal(err)
	}
	if a.Authority != nil || a.Algorithms != nil || a.Label != "" {
		t.Errorf("Unmarshal = %+v", a)
	}
	b, err := tlv.Marshal(a)
	if err != nil || !bytes.Equal(b, unhex(t, "4F 01 01")) {
		t.Errorf("Marshal = % X, %v", b, err)
	}
}

func TestARequiredObjectMustBeThere(t *testing.T) {
	var a application
	if err := tlv.Unmarshal(unhex(t, "50 01 41"), &a); !errors.Is(err, tlv.ErrMissing) {
		t.Errorf("Unmarshal = %v, want ErrMissing", err)
	}
}

func TestUnknownObjectsAndPaddingArePassedOver(t *testing.T) {
	var a application
	if err := tlv.Unmarshal(unhex(t, "FF 99 02 AAAA 00 4F 01 01 FE 00"), &a); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.AID, []byte{1}) {
		t.Errorf("AID = % X", a.AID)
	}
}

func TestTheFirstOfARepeatedObjectIsTaken(t *testing.T) {
	var a application
	if err := tlv.Unmarshal(unhex(t, "4F 01 01 4F 01 02"), &a); err != nil || a.AID[0] != 1 {
		t.Errorf("Unmarshal = % X, %v", a.AID, err)
	}
}

func TestFixedSizesAreChecked(t *testing.T) {
	var a application
	for _, s := range []string{"4F 01 01 5F50 01 01", "4F 01 01 AC 06 80 01 07 06 02 0000"} {
		if err := tlv.Unmarshal(unhex(t, s), &a); !errors.Is(err, tlv.ErrMalformed) {
			t.Errorf("%s: %v, want ErrMalformed", s, err)
		}
	}
}

func TestMalformedInputIsAnError(t *testing.T) {
	var a application
	if err := tlv.Unmarshal(unhex(t, "4F 05 01"), &a); !errors.Is(err, tlv.ErrMalformed) {
		t.Errorf("Unmarshal = %v, want ErrMalformed", err)
	}
}

func TestBadStructsAreRefused(t *testing.T) {
	type untagged struct{ A []byte }
	type badTag struct {
		A []byte `tlv:"zz"`
	}
	type badType struct {
		A int `tlv:"80"`
	}
	type badOption struct {
		A []byte `tlv:"80,sometimes"`
	}
	for _, v := range []any{&untagged{}, &badTag{}, &badType{}, &badOption{}} {
		if _, err := tlv.Marshal(v); err == nil {
			t.Errorf("Marshal(%T) took it", v)
		}
		if err := tlv.Unmarshal(nil, v); err == nil {
			t.Errorf("Unmarshal(%T) took it", v)
		}
	}
	if err := tlv.Unmarshal(nil, application{}); err == nil {
		t.Error("Unmarshal into a struct, not a pointer to one")
	}
	if _, err := tlv.Marshal([]byte{1}); err == nil {
		t.Error("Marshal of a slice")
	}
}

func TestAFieldTaggedDashIsNotAnObject(t *testing.T) {
	type s struct {
		A    []byte `tlv:"80"`
		Note string `tlv:"-"`
	}
	b, err := tlv.Marshal(s{A: []byte{1}, Note: "kept here"})
	if err != nil || !bytes.Equal(b, unhex(t, "80 01 01")) {
		t.Errorf("Marshal = % X, %v", b, err)
	}
}

func FuzzUnmarshal(f *testing.F) {
	f.Add(unhex(f, "4F 06 000010000100 79 07 4F 05 A000000308 AC 06 80 01 07 06 01 00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		var a application
		if err := tlv.Unmarshal(b, &a); err != nil {
			return
		}
		again, err := tlv.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		var b2 application
		if err := tlv.Unmarshal(again, &b2); err != nil {
			t.Fatalf("what Marshal wrote does not unmarshal: %v", err)
		}
	})
}

func ExampleMarshal() {
	type template struct {
		Challenge []byte `tlv:"81,optional"`
		Response  []byte `tlv:"82,optional"`
	}
	type authentication struct {
		Template template `tlv:"7C"`
	}
	b, _ := tlv.Marshal(authentication{Template: template{Challenge: []byte{0xAB}, Response: []byte{}}})
	fmt.Printf("% X\n", b)
	// Output: 7C 05 81 01 AB 82 00
}
