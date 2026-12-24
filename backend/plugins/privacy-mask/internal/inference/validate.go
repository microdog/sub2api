package inference

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"unicode/utf8"
)

var (
	errRequest = errors.New("invalid or oversized inference request")
	errResult  = errors.New("invalid or incomplete inference result")
)

// Zero is a valid start offset and a valid score, not a substitute for a
// missing field. Reject malformed detector replies before applying thresholds.
func (s *Span) UnmarshalJSON(data []byte) error {
	var raw struct {
		Start *int     `json:"start"`
		End   int      `json:"end"`
		Label string   `json:"label"`
		Score *float64 `json:"score"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&raw) != nil || raw.Start == nil || raw.Score == nil || raw.End <= *raw.Start || raw.Label == "" {
		return errResult
	}
	*s = Span{*raw.Start, raw.End, raw.Label, *raw.Score}
	return nil
}

func ValidateModels(names []string) error {
	if len(names) == 0 || len(names) > 2 || (len(names) == 2 && names[0] == names[1]) {
		return errRequest
	}
	for _, name := range names {
		if name != Guard && name != Filter {
			return errRequest
		}
	}
	return nil
}

func ValidateRequest(req Request) error {
	if err := ValidateModels(req.Models); err != nil {
		return err
	}
	if (req.Partition != "" && !ValidDigest(req.Partition)) || (req.Generation != "" && !ValidDigest(req.Generation)) {
		return errRequest
	}
	if len(req.Texts) == 0 || len(req.Texts) > MaxTexts {
		return errRequest
	}
	remaining := MaxBytes
	for _, text := range req.Texts {
		if len(text) == 0 || len(text) > remaining || !utf8.ValidString(text) {
			return errRequest
		}
		remaining -= len(text)
	}
	return nil
}

// Kind translates only labels actually emitted by the selected model. A
// service using an incompatible taxonomy must not silently bypass the policy.
func Kind(model, label string) string {
	switch label {
	case "private_person":
		return "person"
	case "private_address":
		return "address"
	case "private_date":
		return "date"
	}
	switch model {
	case Guard:
		switch label {
		case "email", "phone", "account", "ip_address", "url":
			return label
		case "payment_card":
			return "bank_card"
		case "common_secret":
			return "named_secret"
		}
	case Filter:
		switch label {
		case "private_email":
			return "email"
		case "private_phone":
			return "phone"
		case "private_url":
			return "url"
		case "account_number":
			return "account"
		case "secret":
			return "named_secret"
		}
	}
	return ""
}

// ValidateResults requires exactly one ordered result per requested model
// and one list (possibly empty) per text. Call after ValidateRequest.
func ValidateResults(req Request, results []Result) error {
	if len(results) != len(req.Models) {
		return errResult
	}
	remaining := MaxSpans
	for i, result := range results {
		if result.Model != req.Models[i] || len(result.Spans) != len(req.Texts) {
			return errResult
		}
		for j, spans := range result.Spans {
			if spans == nil || len(spans) > remaining {
				return errResult
			}
			remaining -= len(spans)
			text := req.Texts[j]
			for _, s := range spans {
				if s.Start < 0 || s.End <= s.Start || s.End > len(text) || !utf8.RuneStart(text[s.Start]) ||
					(s.End < len(text) && !utf8.RuneStart(text[s.End])) || math.IsNaN(s.Score) || s.Score < 0 || s.Score > 1 || Kind(result.Model, s.Label) == "" {
					return errResult
				}
			}
		}
	}
	return nil
}
