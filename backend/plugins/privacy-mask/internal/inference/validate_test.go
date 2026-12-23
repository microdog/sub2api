package inference

import (
	"encoding/json"
	"math"
	"testing"
)

func TestValidateResultsRequiresCompleteModelCoverage(t *testing.T) {
	request := Request{Models: []string{Filter, Guard}, Texts: []string{"张伟", "hello"}}
	valid := []Result{
		{Model: Filter, Spans: [][]Span{{{0, 6, "private_person", 0.85}}, {}}},
		{Model: Guard, Spans: [][]Span{{{0, 6, "private_person", 0.98}}, {}}},
	}
	if err := ValidateResults(request, valid); err != nil {
		t.Fatal(err)
	}
	for name, invalid := range map[string][]Result{
		"missing detector": valid[:1], "duplicate": {valid[0], valid[0]},
		"swapped": {valid[1], valid[0]}, "missing text": {valid[0], {Model: Guard, Spans: [][]Span{{}}}},
		"null result": {valid[0], {Model: Guard, Spans: [][]Span{{}, nil}}},
	} {
		if ValidateResults(request, invalid) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	for _, span := range []Span{
		{1, 6, "private_person", .99}, {0, 5, "private_person", .99}, {0, 7, "private_person", .99},
		{0, 6, "private_person", math.NaN()}, {0, 6, "private_person", 1.1}, {0, 6, "private_email", .1},
	} {
		valid[1].Spans[0][0] = span
		if ValidateResults(request, valid) == nil {
			t.Errorf("accepted invalid Guard span %+v", span)
		}
	}
}

func TestMissingWireFieldsCannotWeakenThresholds(t *testing.T) {
	for _, raw := range []string{
		`{"end":3,"label":"email","score":1}`,
		`{"start":0,"end":3,"label":"email"}`,
		`{"start":0,"end":3,"label":"email","score":null}`,
		`{"start":0,"end":3,"label":"email","score":0.8,"text":"raw"}`,
	} {
		var span Span
		if json.Unmarshal([]byte(raw), &span) == nil {
			t.Fatalf("accepted malformed span: %s", raw)
		}
	}
}
