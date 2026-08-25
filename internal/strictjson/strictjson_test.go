package strictjson

import "testing"

func TestDecodeRejectsAmbiguousInput(t *testing.T) {
	type nested struct {
		Value int `json:"value"`
	}
	type document struct {
		Name   string `json:"name"`
		Nested nested `json:"nested"`
	}
	for _, input := range []string{
		`{"name":"a","name":"b","nested":{"value":1}}`,
		`{"name":"a","nested":{"value":1,"value":2}}`,
		`{"name":"a","nested":{"value":1},"unknown":0}`,
		`{"name":"a","nested":{"value":1}} {}`,
	} {
		var got document
		if err := Decode([]byte(input), &got); err == nil {
			t.Fatalf("accepted ambiguous JSON %s", input)
		}
	}
}

func TestDecodeAcceptsOneStrictValue(t *testing.T) {
	var got struct {
		Name string `json:"name"`
	}
	if err := Decode([]byte(`{"name":"spruce"}`), &got); err != nil {
		t.Fatal(err)
	}
	if got.Name != "spruce" {
		t.Fatalf("name=%q", got.Name)
	}
}
