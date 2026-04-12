package bertlv

import (
	"fmt"
	"reflect"
	"testing"
)

func TestTagInfoString(t *testing.T) {
	tests := []struct {
		name string
		tag  TagInfo
		want string
	}{
		{
			name: "universal primitive",
			tag:  TagInfo{Class: Universal, Constructed: false, Number: 1},
			want: "[Universal Primitive 1]",
		},
		{
			name: "application constructed",
			tag:  TagInfo{Class: Application, Constructed: true, Number: 42},
			want: "[Application Constructed 42]",
		},
		{
			name: "context specific primitive",
			tag:  TagInfo{Class: ContextSpecific, Constructed: false, Number: 255},
			want: "[Context Primitive 255]",
		},
		{
			name: "private constructed",
			tag:  TagInfo{Class: Private, Constructed: true, Number: 0},
			want: "[Private Constructed 0]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.tag.String()
			if got != tt.want {
				t.Errorf("TagInfo.String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseGoTag(t *testing.T) {
	tests := []struct {
		name        string
		tag         string
		wantTagInfo TagInfo
		wantOptions []string
		wantErr     bool
	}{
		{
			name:        "hex tag single byte",
			tag:         "0x4F",
			wantTagInfo: TagInfo{Class: Application, Constructed: false, Number: 15},
		},
		{
			name:        "hex tag private constructed",
			tag:         "0xE1",
			wantTagInfo: TagInfo{Class: Private, Constructed: true, Number: 1},
		},
		{
			name:        "hex tag with options",
			tag:         "0x80,omitempty",
			wantTagInfo: TagInfo{Class: ContextSpecific, Constructed: false, Number: 0},
			wantOptions: []string{"omitempty"},
		},
		{
			name:        "explicit decimal universal",
			tag:         "1",
			wantTagInfo: TagInfo{Class: Universal, Constructed: false, Number: 1},
		},
		{
			name:        "explicit decimal with application class",
			tag:         "100,application,omitempty",
			wantTagInfo: TagInfo{Class: Application, Constructed: false, Number: 100},
			wantOptions: []string{"omitempty"},
		},
		{
			name:        "explicit decimal with context class",
			tag:         "3,context",
			wantTagInfo: TagInfo{Class: ContextSpecific, Constructed: false, Number: 3},
		},
		{
			name:        "explicit decimal with private class",
			tag:         "5,private",
			wantTagInfo: TagInfo{Class: Private, Constructed: false, Number: 5},
		},
		{
			name:        "bare decimal not confused with hex",
			tag:         "12",
			wantTagInfo: TagInfo{Class: Universal, Constructed: false, Number: 12},
		},
		{
			name:    "empty tag",
			tag:     "",
			wantErr: true,
		},
		{
			name:    "invalid hex",
			tag:     "0xZZ",
			wantErr: true,
		},
		{
			name:    "tag number exceeds max",
			tag:     "20000",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tagInfo, opts, err := parseGoTag(tt.tag)

			if tt.wantErr {
				if err == nil {
					t.Errorf("parseGoTag(%q) expected error, got none", tt.tag)
				}
				return
			}

			if err != nil {
				t.Fatalf("parseGoTag(%q) unexpected error: %v", tt.tag, err)
			}

			if tagInfo != tt.wantTagInfo {
				t.Errorf("parseGoTag(%q) tagInfo = %v, want %v", tt.tag, tagInfo, tt.wantTagInfo)
			}

			if len(tt.wantOptions) > 0 {
				if len(opts.options) != len(tt.wantOptions) {
					t.Errorf("parseGoTag(%q) options = %v, want %v", tt.tag, opts.options, tt.wantOptions)
				} else {
					for i, opt := range tt.wantOptions {
						if opts.options[i] != opt {
							t.Errorf("parseGoTag(%q) option[%d] = %q, want %q", tt.tag, i, opts.options[i], opt)
						}
					}
				}
			}
		})
	}
}

func TestTagOptions(t *testing.T) {
	tests := []struct {
		name   string
		tag    string
		option string
		want   bool
	}{
		{name: "has omitempty", tag: "0x80,omitempty", option: "omitempty", want: true},
		{name: "has required", tag: "0x80,required", option: "required", want: true},
		{name: "doesn't have omitempty", tag: "0x80,required", option: "omitempty", want: false},
		{name: "no options", tag: "0x80", option: "omitempty", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, opts, err := parseGoTag(tt.tag)
			if err != nil {
				t.Fatalf("parseGoTag() error: %v", err)
			}

			got := opts.contains(tt.option)
			if got != tt.want {
				t.Errorf("tagOptions.contains(%q) = %v, want %v", tt.option, got, tt.want)
			}
		})
	}
}

func TestCachedTypeFields(t *testing.T) {
	type testStruct struct {
		Field1    string `bertlv:"0x01"`
		Field2    int    `bertlv:"0x02,omitempty"`
		Field3    bool   `bertlv:"0x43"` // application class, number 3
		Ignored   string `bertlv:"-"`
		NoTag     string
		unexposed string `bertlv:"0x04"` //nolint:unused // intentionally unexported to test skipping
	}

	clearCache()
	fields := cachedTypeFields(reflect.TypeOf(testStruct{}))

	if len(fields.fields) != 3 {
		t.Fatalf("Expected 3 fields, got %d", len(fields.fields))
	}

	// Check tag mapping
	expected := []struct {
		tagInfo   TagInfo
		name      string
		omitEmpty bool
	}{
		{TagInfo{Class: Universal, Number: 1}, "Field1", false},
		{TagInfo{Class: Universal, Number: 2}, "Field2", true},
		{TagInfo{Class: Application, Number: 3}, "Field3", false},
	}

	for _, exp := range expected {
		fieldIndex, exists := fields.tagToField[exp.tagInfo.key()]
		if !exists {
			t.Errorf("Tag %v not found in mapping", exp.tagInfo)
			continue
		}

		field := fields.fields[fieldIndex]
		if field.name != exp.name {
			t.Errorf("Tag %v mapped to field %q, want %q", exp.tagInfo, field.name, exp.name)
		}
		if field.omitEmpty != exp.omitEmpty {
			t.Errorf("Field %q omitEmpty = %v, want %v", exp.name, field.omitEmpty, exp.omitEmpty)
		}
	}
}

func TestFieldCaching(t *testing.T) {
	type testStruct struct {
		Field1 string `bertlv:"0x01"`
	}

	structType := reflect.TypeOf(testStruct{})

	clearCache()
	if getCacheSize() != 0 {
		t.Errorf("Cache should be empty after clear, got size %d", getCacheSize())
	}

	fields1 := cachedTypeFields(structType)
	if getCacheSize() != 1 {
		t.Errorf("Cache should have 1 entry, got %d", getCacheSize())
	}

	fields2 := cachedTypeFields(structType)
	if getCacheSize() != 1 {
		t.Errorf("Cache should still have 1 entry, got %d", getCacheSize())
	}

	if len(fields1.fields) != len(fields2.fields) {
		t.Errorf("Cached results differ in field count")
	}
}

func TestStructFieldEdgeCases(t *testing.T) {
	type emptyStruct struct{}
	type onlyUnexportedStruct struct {
		field1 string `bertlv:"0x01"` //nolint:unused // intentionally unexported to test skipping
	}
	type onlyIgnoredStruct struct {
		Field1 string `bertlv:"-"`
		Field2 string
	}

	tests := []struct {
		name           string
		structType     reflect.Type
		expectedFields int
	}{
		{"empty struct", reflect.TypeOf(emptyStruct{}), 0},
		{"only unexported fields", reflect.TypeOf(onlyUnexportedStruct{}), 0},
		{"only ignored fields", reflect.TypeOf(onlyIgnoredStruct{}), 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearCache()
			fields := cachedTypeFields(tt.structType)
			if len(fields.fields) != tt.expectedFields {
				t.Errorf("Expected %d fields, got %d", tt.expectedFields, len(fields.fields))
			}
		})
	}
}

func TestValidateTagNumber(t *testing.T) {
	tests := []struct {
		name    string
		tagNum  uint16
		wantErr bool
	}{
		{"valid 0", 0, false},
		{"valid 1", 1, false},
		{"valid max", MaxTagNumber, false},
		{"invalid over max", MaxTagNumber + 1, true},
		{"invalid large", 65535, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateTagNumber(tt.tagNum)
			if tt.wantErr && err == nil {
				t.Errorf("validateTagNumber(%d) expected error", tt.tagNum)
			}
			if !tt.wantErr && err != nil {
				t.Errorf("validateTagNumber(%d) unexpected error: %v", tt.tagNum, err)
			}
		})
	}
}

func TestComplexStructAnalysis(t *testing.T) {
	type nestedStruct struct {
		Value int `bertlv:"0x01"`
	}

	type complexStruct struct {
		String   string       `bertlv:"0x01"`
		Int      int          `bertlv:"0x02,omitempty"`
		Bool     bool         `bertlv:"0x43"` // application, number 3
		Bytes    []byte       `bertlv:"0x84"` // context-specific, number 4
		Nested   nestedStruct `bertlv:"0xE5"` // private, constructed, number 5
		Pointer  *string      `bertlv:"0x06"`
		Slice    []int        `bertlv:"0x07"`
		Iface    interface{}  `bertlv:"0x08"`
		noExport string       `bertlv:"0x09"` //nolint:unused // intentionally unexported to test skipping
		NoTag    string
		Ignored  string `bertlv:"-"`
	}

	clearCache()
	fields := cachedTypeFields(reflect.TypeOf(complexStruct{}))

	expectedFields := 8
	if len(fields.fields) != expectedFields {
		t.Fatalf("Expected %d fields, got %d", expectedFields, len(fields.fields))
	}

	tests := []struct {
		tagInfo     TagInfo
		name        string
		omitEmpty   bool
		shouldExist bool
	}{
		{TagInfo{Class: Universal, Number: 1}, "String", false, true},
		{TagInfo{Class: Universal, Number: 2}, "Int", true, true},
		{TagInfo{Class: Application, Number: 3}, "Bool", false, true},
		{TagInfo{Class: ContextSpecific, Number: 4}, "Bytes", false, true},
		{TagInfo{Class: Private, Constructed: true, Number: 5}, "Nested", false, true}, // 0xE5
		{TagInfo{Class: Universal, Number: 6}, "Pointer", false, true},
		{TagInfo{Class: Universal, Number: 7}, "Slice", false, true},
		{TagInfo{Class: Universal, Number: 8}, "Iface", false, true},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("tag_%s_%s", tt.tagInfo.String(), tt.name), func(t *testing.T) {
			fieldIndex, exists := fields.tagToField[tt.tagInfo.key()]

			if !tt.shouldExist {
				if exists {
					t.Errorf("Tag %v should not exist in mapping", tt.tagInfo)
				}
				return
			}

			if !exists {
				t.Errorf("Tag %v should exist in mapping", tt.tagInfo)
				return
			}

			field := fields.fields[fieldIndex]
			if field.name != tt.name {
				t.Errorf("Tag %v: name = %q, want %q", tt.tagInfo, field.name, tt.name)
			}
			if field.omitEmpty != tt.omitEmpty {
				t.Errorf("Tag %v: omitEmpty = %v, want %v", tt.tagInfo, field.omitEmpty, tt.omitEmpty)
			}
		})
	}
}

func BenchmarkCachedTypeFields(b *testing.B) {
	type benchStruct struct {
		Field1  string      `bertlv:"0x01"`
		Field2  int         `bertlv:"0x02,omitempty"`
		Field3  bool        `bertlv:"0x43"`
		Field4  []byte      `bertlv:"0x84"`
		Field5  int64       `bertlv:"0xC5"`
		Field6  uint32      `bertlv:"0x06"`
		Field7  []int       `bertlv:"0x07"`
		Field8  *string     `bertlv:"0x08"`
		Field9  interface{} `bertlv:"0x09"`
		Field10 float64     `bertlv:"0x0A"`
	}

	structType := reflect.TypeOf(benchStruct{})
	clearCache()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cachedTypeFields(structType)
	}
}
