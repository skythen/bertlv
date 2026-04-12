package bertlv_test

import (
	"fmt"

	"github.com/skythen/bertlv"
)

func ExampleMarshal() {
	data := struct {
		AID   []byte `bertlv:"0x4F"`
		Label string `bertlv:"0x50"`
	}{
		AID:   []byte{0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10},
		Label: "GoCard",
	}

	encoded, err := bertlv.Marshal(data)
	if err != nil {
		panic(err)
	}

	fmt.Printf("%x\n", encoded)
	// Output: 4f07a00000000410105006476f43617264
}

func ExampleUnmarshal() {
	raw := []byte{
		0x4F, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10,
		0x50, 0x06, 0x47, 0x6F, 0x43, 0x61, 0x72, 0x64,
	}

	var result struct {
		AID   []byte `bertlv:"0x4F"`
		Label string `bertlv:"0x50"`
	}

	if err := bertlv.Unmarshal(raw, &result); err != nil {
		panic(err)
	}

	fmt.Printf("AID: %x\n", result.AID)
	fmt.Printf("Label: %s\n", result.Label)
	// Output:
	// AID: a0000000041010
	// Label: GoCard
}

func ExampleMarshalWithTag() {
	data := struct {
		AID   []byte `bertlv:"0x4F"`
		Label string `bertlv:"0x50"`
	}{
		AID:   []byte{0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10},
		Label: "GoCard",
	}

	// Wrap the struct in a constructed TLV with tag 0x6F (FCI Template)
	encoded, err := bertlv.MarshalWithTag(data, "0x6F")
	if err != nil {
		panic(err)
	}

	fmt.Printf("%x\n", encoded)
	// Output: 6f114f07a00000000410105006476f43617264
}

func ExampleUnmarshalWithTag() {
	// Data wrapped in a constructed TLV with tag 0x6F (FCI Template)
	raw := []byte{
		0x6F, 0x11,
		0x4F, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10,
		0x50, 0x06, 0x47, 0x6F, 0x43, 0x61, 0x72, 0x64,
	}

	var result struct {
		AID   []byte `bertlv:"0x4F"`
		Label string `bertlv:"0x50"`
	}

	if err := bertlv.UnmarshalWithTag(raw, &result, "0x6F"); err != nil {
		panic(err)
	}

	fmt.Printf("AID: %x\n", result.AID)
	fmt.Printf("Label: %s\n", result.Label)
	// Output:
	// AID: a0000000041010
	// Label: GoCard
}

func ExampleNewEncoder() {
	e := bertlv.NewEncoder()

	data := struct {
		AID   []byte `bertlv:"0x4F"`
		Label string `bertlv:"0x50"`
	}{
		AID:   []byte{0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10},
		Label: "GoCard",
	}

	if err := e.Encode(data); err != nil {
		panic(err)
	}

	fmt.Printf("%x\n", e.Bytes())
	// Output: 4f07a00000000410105006476f43617264
}

func ExampleNewDecoder() {
	raw := []byte{
		0x4F, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10,
		0x50, 0x06, 0x47, 0x6F, 0x43, 0x61, 0x72, 0x64,
	}

	var result struct {
		AID   []byte `bertlv:"0x4F"`
		Label string `bertlv:"0x50"`
	}

	d := bertlv.NewDecoder(raw)
	if err := d.Decode(&result); err != nil {
		panic(err)
	}

	fmt.Printf("AID: %x\n", result.AID)
	fmt.Printf("Label: %s\n", result.Label)
	// Output:
	// AID: a0000000041010
	// Label: GoCard
}

func ExampleUnmarshalWithOptions() {
	raw := []byte{
		0x4F, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10,
		0x50, 0x06, 0x47, 0x6F, 0x43, 0x61, 0x72, 0x64,
		0x01, 0x01, 0xFF, // unknown tag
	}

	var result struct {
		AID   []byte `bertlv:"0x4F"`
		Label string `bertlv:"0x50"`
	}

	opts := bertlv.Options{
		DisallowUnknownFields: true,
	}

	err := bertlv.UnmarshalWithOptions(raw, &result, opts)
	fmt.Println(err)
	// Output: bertlv: unknown tag [Universal Primitive 1] at offset 17
}
