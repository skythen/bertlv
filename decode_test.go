package bertlv

import (
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

// Test basic tag parsing
func TestParseTag(t *testing.T) {
	tests := []struct {
		name          string
		data          string // hex encoded
		wantTag       uint16
		wantClass     Class
		wantConstruct bool
		wantOffset    int
		wantErr       bool
	}{
		{
			name:          "short form tag 1",
			data:          "01",
			wantTag:       1,
			wantClass:     Universal,
			wantConstruct: false,
			wantOffset:    1,
		},
		{
			name:          "short form tag 30",
			data:          "1e",
			wantTag:       30,
			wantClass:     Universal,
			wantConstruct: false,
			wantOffset:    1,
		},
		{
			name:          "long form tag 31",
			data:          "1f1f",
			wantTag:       31,
			wantClass:     Universal,
			wantConstruct: false,
			wantOffset:    2,
		},
		{
			name:          "long form tag 127",
			data:          "1f7f",
			wantTag:       127,
			wantClass:     Universal,
			wantConstruct: false,
			wantOffset:    2,
		},
		{
			name:          "long form tag 16383",
			data:          "1fff7f",
			wantTag:       16383,
			wantClass:     Universal,
			wantConstruct: false,
			wantOffset:    3,
		},
		{
			name:          "constructed tag",
			data:          "2a", // 0x20 (constructed) | 0x0a (tag 10)
			wantTag:       10,
			wantClass:     Universal,
			wantConstruct: true,
			wantOffset:    1,
		},
		{
			name:          "application class tag",
			data:          "42", // 0x40 (application) | 0x02
			wantTag:       2,
			wantClass:     Application,
			wantConstruct: false,
			wantOffset:    1,
		},
		{
			name:          "context specific tag",
			data:          "83", // 0x80 (context) | 0x03
			wantTag:       3,
			wantClass:     ContextSpecific,
			wantConstruct: false,
			wantOffset:    1,
		},
		{
			name:          "private class tag",
			data:          "c4", // 0xC0 (private) | 0x04
			wantTag:       4,
			wantClass:     Private,
			wantConstruct: false,
			wantOffset:    1,
		},
		{
			name:    "empty data",
			data:    "",
			wantErr: true,
		},
		{
			name:    "incomplete long form",
			data:    "1f",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			tag, err := NewDecoder(data).readTag()

			if tt.wantErr {
				if err == nil {
					t.Errorf("parseTag() expected error, got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("parseTag() unexpected error: %v", err)
			}

			if tag.Number != tt.wantTag {
				t.Errorf("parseTag() tag = %d, want %d", tag.Number, tt.wantTag)
			}
			if tag.Class != tt.wantClass {
				t.Errorf("parseTag() class = %v, want %v", tag.Class, tt.wantClass)
			}
			if tag.Constructed != tt.wantConstruct {
				t.Errorf("parseTag() constructed = %v, want %v", tag.Constructed, tt.wantConstruct)
			}
		})
	}
}

// Test length parsing
func TestParseLength(t *testing.T) {
	tests := []struct {
		name       string
		data       string // hex encoded
		wantLength int
		wantOffset int
		wantErr    bool
	}{
		{
			name:       "short form 0",
			data:       "00",
			wantLength: 0,
			wantOffset: 1,
		},
		{
			name:       "short form 127",
			data:       "7f",
			wantLength: 127,
			wantOffset: 1,
		},
		{
			name:       "long form 128",
			data:       "8180",
			wantLength: 128,
			wantOffset: 2,
		},
		{
			name:       "long form 255",
			data:       "81ff",
			wantLength: 255,
			wantOffset: 2,
		},
		{
			name:       "long form 256",
			data:       "820100",
			wantLength: 256,
			wantOffset: 3,
		},
		{
			name:       "long form 16383",
			data:       "823fff",
			wantLength: 16383,
			wantOffset: 3,
		},
		{
			name:       "long form 65535",
			data:       "82ffff",
			wantLength: 65535,
			wantOffset: 3,
		},
		{
			name:    "indefinite form",
			data:    "80",
			wantErr: true,
		},
		{
			name:    "empty data",
			data:    "",
			wantErr: true,
		},
		{
			name:    "incomplete long form",
			data:    "8201",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			length, err := NewDecoder(data).readLength()

			if tt.wantErr {
				if err == nil {
					t.Errorf("parseLength() expected error, got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("parseLength() unexpected error: %v", err)
			}

			if length != tt.wantLength {
				t.Errorf("parseLength() = %d, want %d", length, tt.wantLength)
			}
		})
	}
}

// Test primitive type decoding
func TestUnmarshalPrimitives(t *testing.T) {
	type testStruct struct {
		String    string `bertlv:"1"`
		Int       int    `bertlv:"2"`
		Int64     int64  `bertlv:"3"`
		Uint      uint   `bertlv:"4"`
		Uint64    uint64 `bertlv:"5"`
		Bool      bool   `bertlv:"6"`
		ByteSlice []byte `bertlv:"7"`
	}

	tests := []struct {
		name    string
		data    string // hex encoded
		want    testStruct
		wantErr bool
	}{
		{
			name: "string decoding",
			data: "010474657374", // Tag 1, len 4, "test"
			want: testStruct{
				String: "test",
			},
		},
		{
			name: "integer decoding",
			data: "0201ff", // Tag 2, len 1, 255
			want: testStruct{
				Int: -1,
			},
		},
		{
			name: "large integer",
			data: "030300ffff", // Tag 3, len 2, 65535
			want: testStruct{
				Int64: 65535,
			},
		},
		{
			name: "unsigned integer",
			data: "04020100", // Tag 4, len 2, 256
			want: testStruct{
				Uint: 256,
			},
		},
		{
			name: "boolean true",
			data: "060101", // Tag 6, len 1, true
			want: testStruct{
				Bool: true,
			},
		},
		{
			name: "boolean false",
			data: "060100", // Tag 6, len 1, false
			want: testStruct{
				Bool: false,
			},
		},
		{
			name: "byte slice",
			data: "0704deadbeef", // Tag 7, len 4, bytes
			want: testStruct{
				ByteSlice: []byte{0xDE, 0xAD, 0xBE, 0xEF},
			},
		},
		{
			name: "empty string",
			data: "0100", // Tag 1, len 0
			want: testStruct{
				String: "",
			},
		},
		{
			name: "zero integer",
			data: "020100", // Tag 2, len 1, 0
			want: testStruct{
				Int: 0,
			},
		},
		{
			name: "multiple fields",
			data: "0103616263" + // String: "abc"
				"02017b" + // Int: 123
				"0704cafebabe", // ByteSlice: [0xCA, 0xFE, 0xBA, 0xBE]
			want: testStruct{
				String:    "abc",
				Int:       123,
				ByteSlice: []byte{0xCA, 0xFE, 0xBA, 0xBE},
			},
		},
		{
			name: "all primitive types",
			data: "010568656c6c6f" + // String: "hello"
				"02012a" + // Int: 42
				"03020100" + // Int64: 256
				"040180" + // Uint: 128
				"0502ffff" + // Uint64: 65535
				"060101" + // Bool: true
				"070212ab", // ByteSlice: [0x12, 0xAB]
			want: testStruct{
				String:    "hello",
				Int:       42,
				Int64:     256,
				Uint:      128,
				Uint64:    65535,
				Bool:      true,
				ByteSlice: []byte{0x12, 0xAB},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			var got testStruct
			err = Unmarshal(data, &got)

			if tt.wantErr {
				if err == nil {
					t.Errorf("Unmarshal() expected error, got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unmarshal() unexpected error: %v", err)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Unmarshal() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Test tag classes decoding
func TestUnmarshalTagClasses(t *testing.T) {
	type testStruct struct {
		Universal   string `bertlv:"1,universal"`
		Application string `bertlv:"2,application"`
		Context     string `bertlv:"3,context"`
		Private     string `bertlv:"4,private"`
	}

	tests := []struct {
		name    string
		data    string // hex encoded
		want    testStruct
		wantErr bool
	}{
		{
			name: "all classes",
			data: "010155" + // Universal
				"420141" + // Application
				"830143" + // Context
				"c40150", // Private
			want: testStruct{
				Universal:   "U",
				Application: "A",
				Context:     "C",
				Private:     "P",
			},
		},
		{
			name: "only universal",
			data: "0103616263", // Universal tag 1, "abc"
			want: testStruct{
				Universal: "abc",
			},
		},
		{
			name: "mixed classes",
			data: "420358595a" + // Application tag 2, "XYZ"
				"8302abcd", // Context tag 3, bytes
			want: testStruct{
				Application: "XYZ",
				Context:     string([]byte{0xAB, 0xCD}),
			},
		},
		{
			name: "wrong class ignored without DisallowUnknownFields",
			data: "820141", // Context class for tag 2, but field expects Application — silently ignored
			want: testStruct{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			var got testStruct
			err = Unmarshal(data, &got)

			if tt.wantErr {
				if err == nil {
					t.Errorf("Unmarshal() expected error, got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unmarshal() unexpected error: %v", err)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Unmarshal() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Test nested struct decoding
func TestUnmarshalNested(t *testing.T) {
	type innerStruct struct {
		Field1 string `bertlv:"1"`
		Field2 int    `bertlv:"2"`
	}

	type outerStruct struct {
		Nested innerStruct `bertlv:"10"`
		Simple string      `bertlv:"11"`
	}

	tests := []struct {
		name    string
		data    string // hex encoded
		want    outerStruct
		wantErr bool
	}{
		{
			name: "nested struct with values",
			data: "2a08" + // Tag 10 constructed, len 8
				"0103616263" + // Field1: "abc"
				"02017b" + // Field2: 123
				"0b0378797a", // Simple: "xyz"
			want: outerStruct{
				Nested: innerStruct{
					Field1: "abc",
					Field2: 123,
				},
				Simple: "xyz",
			},
		},
		{
			name: "empty nested struct",
			data: "2a00" + // Tag 10 constructed, len 0
				"0b0474657374", // Simple: "test"
			want: outerStruct{
				Nested: innerStruct{},
				Simple: "test",
			},
		},
		{
			name: "nested with partial fields",
			data: "2a07" + // Tag 10 constructed, len 7
				"010576616c7565" + // Field1: "value"
				"0b00", // Simple: empty
			want: outerStruct{
				Nested: innerStruct{
					Field1: "value",
				},
				Simple: "",
			},
		},
		{
			name: "deeply nested",
			data: "2a0f" + // Outer constructed
				"010a6e657374656464617461" + // Field1: "nesteddata"
				"020164" + // Field2: 100
				"0b05736f757465", // Simple: "soute"
			want: outerStruct{
				Nested: innerStruct{
					Field1: "nesteddata",
					Field2: 100,
				},
				Simple: "soute",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			var got outerStruct
			err = Unmarshal(data, &got)

			if tt.wantErr {
				if err == nil {
					t.Errorf("Unmarshal() expected error, got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unmarshal() unexpected error: %v", err)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Unmarshal() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestUnmarshalSlices(t *testing.T) {
	type innerStruct struct {
		Value int `bertlv:"1"`
	}

	type testStruct struct {
		ByteSlice   []byte        `bertlv:"1"`
		StructSlice []innerStruct `bertlv:"2"`
	}

	tests := []struct {
		name    string
		data    string // hex encoded
		want    testStruct
		wantErr bool
	}{
		{
			name: "byte slice",
			data: "0103010203", // Primitive byte slice
			want: testStruct{
				ByteSlice: []byte{0x01, 0x02, 0x03},
			},
		},
		{
			name: "struct slice",
			data: "2203010101" + // Tag 2 constructed, len 3, Value=1
				"2203010102", // Tag 2 constructed, len 3, Value=2
			want: testStruct{
				StructSlice: []innerStruct{
					{Value: 1},
					{Value: 2},
				},
			},
		},
		{
			name: "empty slices",
			data: "0100" + // Empty byte slice
				"2200", // Empty struct slice (one occurrence, empty value)
			want: testStruct{
				ByteSlice:   []byte{},
				StructSlice: []innerStruct{{}},
			},
		},
		{
			name: "mixed slices",
			data: "0102abcd" + // ByteSlice: [0xAB, 0xCD]
				"220301010A" + // StructSlice element: {Value: 10}
				"2203010114" + // StructSlice element: {Value: 20}
				"220301011E", // StructSlice element: {Value: 30}
			want: testStruct{
				ByteSlice: []byte{0xAB, 0xCD},
				StructSlice: []innerStruct{
					{Value: 10},
					{Value: 20},
					{Value: 30},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			var got testStruct
			err = Unmarshal(data, &got)

			if tt.wantErr {
				if err == nil {
					t.Errorf("Unmarshal() expected error, got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unmarshal() unexpected error: %v", err)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Unmarshal() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Test unknown field handling
func TestUnmarshalUnknownFields(t *testing.T) {
	type testStruct struct {
		Field1 string `bertlv:"1"`
		Field3 string `bertlv:"3"`
	}

	tests := []struct {
		name string
		data string // hex encoded
		want testStruct
	}{
		{
			name: "unknown field ignored",
			data: "0203646566" + // Unknown tag 2: ignored
				"0103676869", // Field1: "ghi"
			want: testStruct{
				Field1: "ghi",
			},
		},
		{
			name: "multiple unknown fields",
			data: "0203646566" + // Unknown tag 2
				"0103616263" + // Field1: "abc"
				"0403787978" + // Unknown tag 4
				"0502aaaa" + // Unknown tag 5
				"0303676869", // Field3: "ghi"
			want: testStruct{
				Field1: "abc",
				Field3: "ghi",
			},
		},
		{
			name: "only unknown fields",
			data: "0203646566" + // Unknown tag 2
				"0403787978", // Unknown tag 4
			want: testStruct{}, // All fields remain empty
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			var got testStruct
			err = Unmarshal(data, &got)
			if err != nil {
				t.Fatalf("Unmarshal() unexpected error: %v", err)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Unmarshal() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Test error cases
func TestUnmarshalErrors(t *testing.T) {
	type testStruct struct {
		Field1 string `bertlv:"1"`
	}

	tests := []struct {
		name    string
		data    string // hex encoded
		target  interface{}
		wantErr bool
		errType string
	}{
		{
			name:    "nil pointer",
			data:    "0103616263",
			target:  (*testStruct)(nil),
			wantErr: true,
			errType: "InvalidUnmarshalError",
		},
		{
			name:    "non-pointer",
			data:    "0103616263",
			target:  testStruct{},
			wantErr: true,
			errType: "InvalidUnmarshalError",
		},
		{
			name:    "truncated tag",
			data:    "1f", // Long form tag without continuation
			target:  &testStruct{},
			wantErr: true,
		},
		{
			name:    "truncated length",
			data:    "0182", // Long form length without value bytes
			target:  &testStruct{},
			wantErr: true,
		},
		{
			name:    "truncated value",
			data:    "0105616263", // Length 5 but only 3 bytes
			target:  &testStruct{},
			wantErr: true,
		},
		{
			name:    "indefinite length",
			data:    "0180", // Indefinite length form
			target:  &testStruct{},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			err = Unmarshal(data, tt.target)

			if !tt.wantErr {
				if err != nil {
					t.Errorf("Unmarshal() unexpected error: %v", err)
				}
				return
			}

			if err == nil {
				t.Errorf("Unmarshal() expected error, got none")
			}
		})
	}
}

// Test custom unmarshaler
type customString string

func (c *customString) UnmarshalBERTLV(data []byte) error {
	// Reverse the bytes
	reversed := make([]byte, len(data))
	for i := range data {
		reversed[i] = data[len(data)-1-i]
	}
	*c = customString(reversed)
	return nil
}

func (c *customBool) UnmarshalBERTLV(data []byte) error {
	if len(data) == 0 {
		*c = false
		return nil
	}
	*c = data[0] == 0xFF
	return nil
}

func TestCustomUnmarshaler(t *testing.T) {
	type testStruct struct {
		Custom     customString `bertlv:"1"`
		Normal     string       `bertlv:"2"`
		CustomBool customBool   `bertlv:"3"`
		Bool       bool         `bertlv:"4"`
	}

	tests := []struct {
		name string
		data string // hex encoded
		want testStruct
	}{
		{
			name: "custom unmarshaler",
			data: "0103616263" + // Custom: "abc" -> will be reversed to "cba"
				"020378797a" + // Normal: "xyz"
				"030101" +
				"040101",
			want: testStruct{
				Custom:     "cba",
				Normal:     "xyz",
				CustomBool: false,
				Bool:       true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			var got testStruct
			err = Unmarshal(data, &got)
			if err != nil {
				t.Fatalf("Unmarshal() unexpected error: %v", err)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Unmarshal() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Test pointer fields
func TestUnmarshalPointers(t *testing.T) {
	type testStruct struct {
		StringPtr *string `bertlv:"1"`
		IntPtr    *int    `bertlv:"2"`
		BoolPtr   *bool   `bertlv:"3"`
	}

	strVal := "test"
	intVal := 42
	boolVal := true

	tests := []struct {
		name string
		data string // hex encoded
		want testStruct
	}{
		{
			name: "all pointers set",
			data: "010474657374" + // StringPtr: "test"
				"02012a" + // IntPtr: 42
				"030101", // BoolPtr: true
			want: testStruct{
				StringPtr: &strVal,
				IntPtr:    &intVal,
				BoolPtr:   &boolVal,
			},
		},
		{
			name: "partial pointers",
			data: "010474657374", // Only StringPtr
			want: testStruct{
				StringPtr: &strVal,
				IntPtr:    nil,
				BoolPtr:   nil,
			},
		},
		{
			name: "no data",
			data: "",
			want: testStruct{
				StringPtr: nil,
				IntPtr:    nil,
				BoolPtr:   nil,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			var got testStruct
			err = Unmarshal(data, &got)
			if err != nil {
				t.Fatalf("Unmarshal() unexpected error: %v", err)
			}

			// Compare pointer values
			if !pointerEqual(got.StringPtr, tt.want.StringPtr) {
				t.Errorf("StringPtr mismatch: got %v, want %v", ptrValue(got.StringPtr), ptrValue(tt.want.StringPtr))
			}
			if !pointerEqual(got.IntPtr, tt.want.IntPtr) {
				t.Errorf("IntPtr mismatch: got %v, want %v", ptrValue(got.IntPtr), ptrValue(tt.want.IntPtr))
			}
			if !pointerEqual(got.BoolPtr, tt.want.BoolPtr) {
				t.Errorf("BoolPtr mismatch: got %v, want %v", ptrValue(got.BoolPtr), ptrValue(tt.want.BoolPtr))
			}
		})
	}
}

// Helper functions for pointer comparison
func pointerEqual[T comparable](a, b *T) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func ptrValue[T any](p *T) interface{} {
	if p == nil {
		return nil
	}
	return *p
}

func TestCustomBoolUnmarshaler(t *testing.T) {
	type testStruct struct {
		Custom customBool `bertlv:"1"`
		Normal bool       `bertlv:"2"`
	}

	tests := []struct {
		name string
		data string // hex encoded
		want testStruct
	}{
		{
			name: "custom bool true",
			data: "0101ff" + // Custom: 0xFF -> true via custom logic
				"020101", // Normal: 0x01 -> true via standard logic
			want: testStruct{
				Custom: true,
				Normal: true,
			},
		},
		{
			name: "custom bool false from zero",
			data: "010100" + // Custom: 0x00 -> false via custom logic
				"020100", // Normal: 0x00 -> false via standard logic
			want: testStruct{
				Custom: false,
				Normal: false,
			},
		},
		{
			name: "custom bool false from non-FF",
			data: "010101" + // Custom: 0x01 -> false via custom logic (not 0xFF)
				"020101", // Normal: 0x01 -> true via standard logic
			want: testStruct{
				Custom: false, // Custom logic: only 0xFF is true
				Normal: true,  // Standard logic: non-zero is true
			},
		},
		{
			name: "empty custom bool",
			data: "010100", // Custom: empty -> false via custom logic
			want: testStruct{
				Custom: false,
				Normal: false,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			var got testStruct
			err = Unmarshal(data, &got)
			if err != nil {
				t.Fatalf("Unmarshal() unexpected error: %v", err)
			}

			if got.Custom != tt.want.Custom {
				t.Errorf("Custom bool: got %v, want %v", got.Custom, tt.want.Custom)
			}
			if got.Normal != tt.want.Normal {
				t.Errorf("Normal bool: got %v, want %v", got.Normal, tt.want.Normal)
			}
		})
	}
}

// Test edge cases and boundary conditions
func TestUnmarshalEdgeCases(t *testing.T) {
	type testStruct struct {
		Field1 string `bertlv:"1"`
		Field2 int    `bertlv:"2"`
	}

	tests := []struct {
		name    string
		data    string // hex encoded
		want    testStruct
		wantErr bool
	}{
		{
			name: "maximum short form tag",
			data: "1e03616263", // Tag 30 (max short form), "abc"
			want: testStruct{
				Field1: "", // Tag 30 doesn't match any field
			},
		},
		{
			name: "minimum long form tag",
			data: "1f1f03616263", // Tag 31 (min long form), "abc"
			want: testStruct{
				Field1: "", // Tag 31 doesn't match any field
			},
		},
		{
			name: "maximum short form length",
			data: "017f" + strings.Repeat("41", 127), // Tag 1, len 127, 'A' repeated
			want: testStruct{
				Field1: strings.Repeat("A", 127),
			},
		},
		{
			name: "minimum long form length",
			data: "018180" + strings.Repeat("42", 128), // Tag 1, len 128, 'B' repeated
			want: testStruct{
				Field1: strings.Repeat("B", 128),
			},
		},
		{
			name: "zero length field",
			data: "0100" + // Tag 1, len 0
				"020100", // Tag 2, len 1, value 0
			want: testStruct{
				Field1: "",
				Field2: 0,
			},
		},
		{
			name: "large tag number",
			data: "1fff7f03616263", // Tag 16383 (max allowed), "abc"
			want: testStruct{
				Field1: "", // Large tag doesn't match
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			var got testStruct
			err = Unmarshal(data, &got)

			if tt.wantErr {
				if err == nil {
					t.Errorf("Unmarshal() expected error, got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unmarshal() unexpected error: %v", err)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Unmarshal() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Test integer encoding edge cases
func TestUnmarshalIntegerEdgeCases(t *testing.T) {
	type testStruct struct {
		SignedInt   int64  `bertlv:"1"`
		UnsignedInt uint64 `bertlv:"2"`
	}

	tests := []struct {
		name string
		data string // hex encoded
		want testStruct
	}{
		{
			name: "negative one",
			data: "0101ff", // -1 in two's complement
			want: testStruct{
				SignedInt: -1,
			},
		},
		{
			name: "positive 127",
			data: "01017f", // 127 (max positive in one byte without padding)
			want: testStruct{
				SignedInt: 127,
			},
		},
		{
			name: "positive 128",
			data: "01020080", // 128 (needs padding to avoid sign bit)
			want: testStruct{
				SignedInt: 128,
			},
		},
		{
			name: "negative 128",
			data: "010180", // -128 in two's complement
			want: testStruct{
				SignedInt: -128,
			},
		},
		{
			name: "large positive",
			data: "02040100ffff", // 65535 as unsigned
			want: testStruct{
				UnsignedInt: 16842751,
			},
		},
		{
			name: "zero values",
			data: "010100" + // SignedInt: 0
				"020100", // UnsignedInt: 0
			want: testStruct{
				SignedInt:   0,
				UnsignedInt: 0,
			},
		},
		{
			name: "multi-byte negative",
			data: "0102ff80", // -128 in two bytes
			want: testStruct{
				SignedInt: -128,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := hex.DecodeString(tt.data)
			if err != nil {
				t.Fatalf("Invalid test data: %v", err)
			}

			var got testStruct
			err = Unmarshal(data, &got)
			if err != nil {
				t.Fatalf("Unmarshal() unexpected error: %v", err)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Unmarshal() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
