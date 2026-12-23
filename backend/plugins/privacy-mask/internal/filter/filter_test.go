//go:build linux && amd64

package filter

import (
	"context"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

func TestOpenRejectsUnconfiguredNativeInstall(t *testing.T) {
	if _, err := Open(t.TempDir(), "cpu", 1); err == nil {
		t.Fatal("Open unexpectedly accepted an installation without its native library")
	}
	if _, err := Open(t.TempDir(), "gpu", 1); err == nil {
		t.Fatal("Open unexpectedly accepted an unsupported device")
	}
	if _, err := Open(t.TempDir(), "cpu", -1); err == nil {
		t.Fatal("Open unexpectedly accepted a negative thread count")
	}
}

func TestNativeModel(t *testing.T) {
	root := os.Getenv("PRIVACY_TEST_ROOT")
	device := os.Getenv("PRIVACY_TEST_DEVICE")
	if root == "" || device == "" {
		t.Skip("set PRIVACY_TEST_ROOT and PRIVACY_TEST_DEVICE to run the pinned native model")
	}
	m, err := Open(root, device, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err := m.Detect(context.Background(), "\xff"); err == nil {
		t.Fatal("Detect accepted invalid UTF-8")
	}
	if _, err := m.Detect(context.Background(), ""); err != nil {
		t.Fatalf("empty input: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := m.Detect(ctx, "anything"); err == nil {
		t.Fatal("Detect ignored cancellation")
	}
	if _, err := m.Detect(context.Background(), strings.Repeat("x", inference.MaxBytes+1)); err == nil {
		t.Fatal("Detect accepted an oversized field")
	}
	// The native token cap must not silently truncate or leave a sticky
	// classification error on the next request using the same weights.
	if _, err := m.Detect(t.Context(), strings.Repeat(" hello", 128001)); err == nil {
		t.Fatal("Detect accepted more than 128,000 tokens")
	}
	text := "Hello, my name is Alice Example. Please email alice.example@example.com."
	spans, err := m.Detect(context.Background(), text)
	if err != nil {
		t.Fatal(err)
	}
	if len(spans) == 0 {
		t.Fatal("expected at least one native entity")
	}
	for _, span := range spans {
		if span.Start < 0 || span.End <= span.Start || span.End > len(text) || !utf8.ValidString(text[span.Start:span.End]) {
			t.Fatalf("invalid UTF-8 byte offsets: %+v", span)
		}
		if span.Label == "" || span.Score < 0 || span.Score > 1 {
			t.Fatalf("invalid native entity: %+v", span)
		}
	}
	longText := strings.Repeat("ordinary text continues here. ", 1100) + " Please contact bob.smith@example.com at end."
	longSpans, err := m.Detect(context.Background(), longText)
	if err != nil {
		t.Fatalf("long overlapping input: %v", err)
	}
	foundTrailing := false
	for _, span := range longSpans {
		if span.Label == "private_email" && longText[span.Start:span.End] == "bob.smith@example.com" {
			foundTrailing = true
		}
	}
	if !foundTrailing {
		t.Fatal("detector missed an entity after the overlapping native windows")
	}
}

var _ inference.Model = (*model)(nil)
