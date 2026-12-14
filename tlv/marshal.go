package tlv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
)

// ErrMissing is a data object that a field is not optional for, missing from
// what Unmarshal reads.
var ErrMissing = errors.New("tlv: a data object is missing")

// Marshal encodes v, a struct or a pointer to one, as its fields' data objects
// one after another. With [Unmarshal], it maps a struct to the data objects a
// card reads and writes, as encoding/asn1 does for DER: each exported field is
// a data object, whose tag the field's tlv tag gives in hex, as the standards
// print it.
//
//	type template struct {
//		Witness   []byte `tlv:"80,optional"`
//		Challenge []byte `tlv:"81,optional"`
//		Response  []byte `tlv:"82,optional"`
//	}
//
// A field's type says how its value is laid out:
//
//   - []byte and string: the value as it is;
//   - [N]byte: a value of exactly N bytes;
//   - an unsigned integer, or a type made from one: big-endian, in exactly its
//     size;
//   - a struct, or a pointer to one: a constructed data object, whose value is
//     the data objects of the struct's fields;
//   - a slice of any of these but byte: the data object repeated, once for each
//     element, as many times as it occurs.
//
// The option optional, after the tag, lets a data object be missing: Unmarshal
// leaves the field as it is, and Marshal writes nothing for a nil slice, nil
// pointer or zero value. A non-nil empty slice is written as a data object of
// no value, such as the "82 00" that asks a card for a response. A field
// tagged "-" is not a data object.
//
// Unmarshal passes over data objects whose tags no field names, and takes the
// first of those a field that is not a slice names, as [Find] does.
func Marshal(v any) ([]byte, error) {
	return AppendMarshal(nil, v)
}

// AppendMarshal appends Marshal's encoding of v to b.
func AppendMarshal(b []byte, v any) ([]byte, error) {
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Pointer {
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return b, fmt.Errorf("tlv: marshal %T, which is not a struct", v)
	}
	return appendStruct(b, rv)
}

// Unmarshal decodes the data objects in b into v, a pointer to a struct. A
// field's value aliases b.
func Unmarshal(b []byte, v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("tlv: unmarshal into %T, which is not a pointer to a struct", v)
	}
	return unmarshalStruct(b, rv.Elem())
}

// field is what a struct field's tlv tag says.
type field struct {
	index    int
	name     string
	tag      Tag
	optional bool
}

var fieldsOf sync.Map // reflect.Type → []field, or error

func fields(t reflect.Type) ([]field, error) {
	if f, ok := fieldsOf.Load(t); ok {
		if fs, ok := f.([]field); ok {
			return fs, nil
		}
		return nil, f.(error) //nolint:forcetypeassert // only []field and error are stored
	}
	fs, err := parseFields(t)
	if err != nil {
		fieldsOf.Store(t, err)
		return nil, err
	}
	fieldsOf.Store(t, fs)
	return fs, nil
}

func parseFields(t reflect.Type) ([]field, error) {
	var fs []field
	seen := make(map[Tag]string)
	for i := range t.NumField() {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		spec, ok := sf.Tag.Lookup("tlv")
		if spec == "-" {
			continue
		}
		if !ok {
			return nil, fmt.Errorf("tlv: %v.%s has no tlv tag", t, sf.Name)
		}
		name, opts, _ := strings.Cut(spec, ",")
		n, err := strconv.ParseUint(name, 16, 32)
		if err != nil || !validTag(Tag(n)) {
			return nil, fmt.Errorf("tlv: %v.%s: %q is not a valid BER-TLV tag in hex", t, sf.Name, name)
		}
		tag := Tag(n)
		if prev, dup := seen[tag]; dup {
			return nil, fmt.Errorf("tlv: %v.%s duplicates tag %v of %s", t, sf.Name, tag, prev)
		}
		seen[tag] = sf.Name
		f := field{index: i, name: sf.Name, tag: tag}
		for o := range strings.SplitSeq(opts, ",") {
			switch o {
			case "":
			case "optional":
				f.optional = true
			default:
				return nil, fmt.Errorf("tlv: %v.%s: unknown option %q", t, sf.Name, o)
			}
		}
		if err := supported(sf.Type); err != nil {
			return nil, fmt.Errorf("tlv: %v.%s: %w", t, sf.Name, err)
		}
		fs = append(fs, f)
	}
	return fs, nil
}

// validTag reports whether tag encodes cleanly as a non-padding BER-TLV tag
// that Decode will read back identically.
func validTag(tag Tag) bool {
	if tag == 0 || tag == 0xFF {
		return false
	}
	b := Append(nil, tag, nil)
	got, rest, err := Decode(b)
	return err == nil && len(rest) == 0 && got.Tag == tag
}

// repeated reports whether a field of type t is a data object repeated: a
// slice, but not of bytes.
func repeated(t reflect.Type) bool {
	return t.Kind() == reflect.Slice && t.Elem() != reflect.TypeFor[byte]()
}

func supported(t reflect.Type) error {
	if repeated(t) {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return nil
		}
	case reflect.String, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Struct:
		return nil
	case reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return nil
		}
	case reflect.Pointer:
		if t.Elem().Kind() == reflect.Struct {
			return nil
		}
	default:
	}
	return fmt.Errorf("a field of type %v, which has no TLV encoding", t)
}

func appendStruct(b []byte, v reflect.Value) ([]byte, error) {
	fs, err := fields(v.Type())
	if err != nil {
		return b, err
	}
	for _, f := range fs {
		fv := v.Field(f.index)
		if repeated(fv.Type()) {
			for i := range fv.Len() {
				if b, err = appendObject(b, f.tag, fv.Index(i)); err != nil {
					return b, fmt.Errorf("tlv: %s: %w", f.name, err)
				}
			}
			continue
		}
		if f.optional && absent(fv) {
			continue
		}
		if b, err = appendObject(b, f.tag, fv); err != nil {
			return b, fmt.Errorf("tlv: %s: %w", f.name, err)
		}
	}
	return b, nil
}

// absent reports whether an optional field is left out: a nil slice or
// pointer, or a zero value of any other type.
func absent(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Slice, reflect.Pointer:
		return v.IsNil()
	default:
		return v.IsZero()
	}
}

func appendObject(b []byte, tag Tag, v reflect.Value) ([]byte, error) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return b, errors.New("a nil pointer, which is not optional")
		}
		return appendObject(b, tag, v.Elem())
	case reflect.Struct:
		value, err := appendStruct(nil, v)
		if err != nil {
			return b, err
		}
		return Append(b, tag, value), nil
	case reflect.Slice:
		return Append(b, tag, v.Bytes()), nil
	case reflect.String:
		return Append(b, tag, []byte(v.String())), nil
	case reflect.Array:
		value := make([]byte, v.Len())
		reflect.Copy(reflect.ValueOf(value), v)
		return Append(b, tag, value), nil
	default: // an unsigned integer
		value := binary.BigEndian.AppendUint64(nil, v.Uint())
		return Append(b, tag, value[8-v.Type().Size():]), nil
	}
}

const maxUnmarshalDepth = 32

func unmarshalStruct(b []byte, v reflect.Value) error {
	return unmarshalStructDepth(b, v, 0)
}

func unmarshalStructDepth(b []byte, v reflect.Value, depth int) error {
	if depth > maxUnmarshalDepth {
		return fmt.Errorf("%w: nesting exceeds %d levels", ErrMalformed, maxUnmarshalDepth)
	}
	fs, err := fields(v.Type())
	if err != nil {
		return err
	}
	byTag := make(map[Tag]*field, len(fs))
	for i := range fs {
		byTag[fs[i].tag] = &fs[i]
	}
	seen := make(map[Tag]bool, len(fs))
	for t, err := range All(b) {
		if err != nil {
			return err
		}
		f, ok := byTag[t.Tag]
		if !ok {
			continue
		}
		fv := v.Field(f.index)
		if repeated(fv.Type()) {
			if !seen[t.Tag] {
				fv.SetLen(0)
			}
			elem := reflect.New(fv.Type().Elem()).Elem()
			if err := setObject(elem, t.Value, depth+1); err != nil {
				return fmt.Errorf("tlv: %s (%v): %w", f.name, t.Tag, err)
			}
			fv.Set(reflect.Append(fv, elem))
		} else if !seen[t.Tag] {
			if err := setObject(fv, t.Value, depth+1); err != nil {
				return fmt.Errorf("tlv: %s (%v): %w", f.name, t.Tag, err)
			}
		}
		seen[t.Tag] = true
	}
	for _, f := range fs {
		if !seen[f.tag] && !f.optional && !repeated(v.Field(f.index).Type()) {
			return fmt.Errorf("%w: %s (%v)", ErrMissing, f.name, f.tag)
		}
	}
	return nil
}

func setObject(v reflect.Value, value []byte, depth int) error {
	switch v.Kind() {
	case reflect.Pointer:
		p := reflect.New(v.Type().Elem())
		if err := unmarshalStructDepth(value, p.Elem(), depth); err != nil {
			return err
		}
		v.Set(p)
	case reflect.Struct:
		return unmarshalStructDepth(value, v, depth)
	case reflect.Slice:
		v.SetBytes(value)
	case reflect.String:
		v.SetString(string(value))
	case reflect.Array:
		if len(value) != v.Len() {
			return fmt.Errorf("%w: %d bytes, not %d", ErrMalformed, len(value), v.Len())
		}
		reflect.Copy(v, reflect.ValueOf(value))
	default: // an unsigned integer
		size := int(v.Type().Size())
		if len(value) != size {
			return fmt.Errorf("%w: %d bytes, not %d", ErrMalformed, len(value), size)
		}
		var n uint64
		for _, x := range value {
			n = n<<8 | uint64(x)
		}
		v.SetUint(n)
	}
	return nil
}
