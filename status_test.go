package iso7816

import (
	"bytes"
	"errors"
	"testing"
)

func TestParseResponse(t *testing.T) {
	r, err := ParseResponse([]byte{0x01, 0x02, 0x90, 0x00})
	if err != nil || !bytes.Equal(r.Data, []byte{1, 2}) || r.Status != StatusOK {
		t.Errorf("ParseResponse = %+v, %v", r, err)
	}
	if _, err := ParseResponse([]byte{0x90}); err == nil {
		t.Error("an answer of one byte was parsed")
	}
	enc, err := r.MarshalBinary()
	if err != nil || !bytes.Equal(enc, []byte{0x01, 0x02, 0x90, 0x00}) {
		t.Errorf("MarshalBinary = % X, %v", enc, err)
	}
}

func FuzzParseResponse(f *testing.F) {
	f.Add([]byte{0x90, 0x00})
	f.Add([]byte{0x01, 0x61, 0x10})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseResponse(b)
		if err != nil {
			return
		}
		if enc, err := r.MarshalBinary(); err != nil || !bytes.Equal(enc, b) {
			t.Fatalf("%X parsed as %+v, encoded as %X (%v)", b, r, enc, err)
		}
	})
}

func TestStatusWords(t *testing.T) {
	if n, ok := Status(0x6110).MoreData(); !ok || n != 16 {
		t.Errorf("6110 MoreData = %d, %v", n, ok)
	}
	if n, ok := Status(0x6100).MoreData(); !ok || n != 256 {
		t.Errorf("6100 MoreData = %d, %v; 00 is 256", n, ok)
	}
	if n, ok := Status(0x6C20).WrongLength(); !ok || n != 32 {
		t.Errorf("6C20 WrongLength = %d, %v", n, ok)
	}
	if n, ok := Status(0x63C2).RetriesLeft(); !ok || n != 2 {
		t.Errorf("63C2 RetriesLeft = %d, %v", n, ok)
	}
	for _, s := range []Status{StatusOK, ErrFileNotFound, 0x6300} {
		if _, ok := s.MoreData(); ok {
			t.Errorf("%04X says there is more", uint16(s))
		}
		if _, ok := s.RetriesLeft(); ok {
			t.Errorf("%04X says it is a failed verification", uint16(s))
		}
	}
	if !StatusOK.OK() || ErrFileNotFound.OK() {
		t.Error("OK is wrong")
	}
}

func TestStatusMessages(t *testing.T) {
	for s, want := range map[Status]string{
		ErrFileNotFound: "file or application not found (6A82)",
		0x63C1:          "verification failed, 1 tries left (63C1)",
		0x6F42:          "status 6F42",
	} {
		if got := s.Error(); got != want {
			t.Errorf("%04X: %q, want %q", uint16(s), got, want)
		}
	}
}

func TestEveryFailedVerificationIsErrVerificationFailed(t *testing.T) {
	var err error = &Error{INS: 0x20, Status: 0x63C2}
	if !errors.Is(err, ErrVerificationFailed) {
		t.Errorf("%v is not ErrVerificationFailed", err)
	}
	if errors.Is(err, ErrSecurityNotSatisfied) {
		t.Errorf("%v is ErrSecurityNotSatisfied", err)
	}
	s, ok := errors.AsType[Status](err)
	if !ok {
		t.Fatalf("%v holds no Status", err)
	}
	if n, ok := s.RetriesLeft(); !ok || n != 2 {
		t.Errorf("RetriesLeft = %d, %v", n, ok)
	}
	if errors.Is(ErrFileNotFound, ErrVerificationFailed) {
		t.Error("6A82 is a failed verification")
	}
}
