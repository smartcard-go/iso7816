package iso7816

import "fmt"

//go:generate go tool -modfile=tools/go.mod enumer -type=Status -linecomment -output status_enumer.go

// Status is the status word SW1-SW2 that ends a card's answer. Any but
// [StatusOK] is an error: the named ones are those of ISO/IEC 7816-4.
type Status uint16

const (
	StatusOK Status = 0x9000 // success

	ErrCorruptedData        Status = 0x6281 // part of the returned data may be corrupted
	ErrEndOfFile            Status = 0x6282 // end of file or record reached before reading Ne bytes
	ErrFileDeactivated      Status = 0x6283 // selected file deactivated
	ErrInvalidFCI           Status = 0x6284 // file control information not formatted correctly
	ErrFileTerminated       Status = 0x6285 // selected file in termination state
	ErrNoSensorData         Status = 0x6286 // no input data available from a sensor
	ErrAuthenticationFailed Status = 0x6300 // authentication failed

	// ErrVerificationFailed is any 63CX: a verification failed, and
	// [Status.RetriesLeft] says how many tries remain.
	ErrVerificationFailed Status = 0x63C0 // verification failed

	ErrMemoryFailure              Status = 0x6581 // memory failure
	ErrWrongLength                Status = 0x6700 // wrong length
	ErrLogicalChannelUnsupported  Status = 0x6881 // logical channel not supported
	ErrSecureMessagingUnsupported Status = 0x6882 // secure messaging not supported
	ErrLastCommandExpected        Status = 0x6883 // last command of the chain expected
	ErrChainingUnsupported        Status = 0x6884 // command chaining not supported
	ErrIncompatibleFile           Status = 0x6981 // command incompatible with file structure
	ErrSecurityNotSatisfied       Status = 0x6982 // security status not satisfied
	ErrAuthenticationBlocked      Status = 0x6983 // authentication method blocked
	ErrReferenceDataNotUsable     Status = 0x6984 // reference data not usable
	ErrConditionsNotSatisfied     Status = 0x6985 // conditions of use not satisfied
	ErrCommandNotAllowed          Status = 0x6986 // command not allowed (no current EF)
	ErrSecureMessagingMissing     Status = 0x6987 // expected secure messaging data objects missing
	ErrSecureMessagingIncorrect   Status = 0x6988 // incorrect secure messaging data objects
	ErrIncorrectData              Status = 0x6A80 // incorrect parameters in the data field
	ErrFunctionNotSupported       Status = 0x6A81 // function not supported
	ErrFileNotFound               Status = 0x6A82 // file or application not found
	ErrRecordNotFound             Status = 0x6A83 // record not found
	ErrNotEnoughMemory            Status = 0x6A84 // not enough memory space in the file
	ErrIncorrectP1P2              Status = 0x6A86 // incorrect parameters P1-P2
	ErrReferenceDataNotFound      Status = 0x6A88 // referenced data or reference data not found
	ErrWrongP1P2                  Status = 0x6B00 // wrong parameters P1-P2
	ErrINSNotSupported            Status = 0x6D00 // instruction code not supported or invalid
	ErrCLANotSupported            Status = 0x6E00 // class not supported
	ErrNoPreciseDiagnosis         Status = 0x6F00 // no precise diagnosis
)

// SW1 is the status word's first byte.
func (s Status) SW1() byte { return byte(s >> 8) }

// SW2 is the status word's second byte.
func (s Status) SW2() byte { return byte(s) }

// OK reports whether the status is [StatusOK].
func (s Status) OK() bool { return s == StatusOK }

// MoreData reports a 61XX status: the answer goes on, and n more bytes can be
// fetched with [GetResponse].
func (s Status) MoreData() (n int, ok bool) {
	if s.SW1() != 0x61 {
		return 0, false
	}
	return shortLength(s.SW2()), true
}

// WrongLength reports a 6CXX status: the command must be sent again, expecting
// ne bytes.
func (s Status) WrongLength() (ne int, ok bool) {
	if s.SW1() != 0x6C {
		return 0, false
	}
	return shortLength(s.SW2()), true
}

// RetriesLeft reports a 63CX status: a verification failed, and n tries remain.
func (s Status) RetriesLeft() (n int, ok bool) {
	if s&0xFFF0 != ErrVerificationFailed {
		return 0, false
	}
	return int(s & 0x000F), true
}

func (s Status) Error() string {
	if n, ok := s.RetriesLeft(); ok {
		return fmt.Sprintf("verification failed, %d tries left (%04X)", n, uint16(s))
	}
	if s.IsAStatus() {
		return fmt.Sprintf("%s (%04X)", s.String(), uint16(s))
	}
	return fmt.Sprintf("status %04X", uint16(s))
}

// Is matches every 63CX to [ErrVerificationFailed], however many tries remain.
func (s Status) Is(target error) bool {
	t, ok := target.(Status)
	if !ok || t != ErrVerificationFailed {
		return false
	}
	_, failed := s.RetriesLeft()
	return failed
}

// Error is a command a card answered with a status other than [StatusOK]. It
// unwraps to that [Status], for errors.Is(err, iso7816.ErrFileNotFound) or
// errors.AsType[iso7816.Status](err).
type Error struct {
	INS    byte
	Status Status
}

func (e *Error) Error() string { return fmt.Sprintf("iso7816: INS %02X: %v", e.INS, e.Status) }

func (e *Error) Unwrap() error { return e.Status }
