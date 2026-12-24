//go:build linux && amd64

package filter

import (
	"context"
	"math"
	"os"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
	"unsafe"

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

	batchTexts := []string{"Contact alice@example.com", "ordinary short field", longText}
	want := make([][]inference.Span, len(batchTexts))
	for i, input := range batchTexts {
		want[i], err = m.Detect(context.Background(), input)
		if err != nil {
			t.Fatalf("single field %d: %v", i, err)
		}
	}
	partition := strings.Repeat("a", 64)
	var work inference.Work
	workCtx := inference.WithWork(context.Background(), &work)
	var firstForwards int64
	var maxScoreDifference float64
	for round := range 2 {
		p, planErr := m.Plan(workCtx, batchTexts, inference.Options{Partition: partition, Batching: true})
		if planErr != nil {
			t.Fatal(planErr)
		}
		for {
			done, stepErr := p.Step(workCtx)
			if stepErr != nil {
				p.Close()
				t.Fatalf("batched round %d: %v", round, stepErr)
			}
			if done {
				break
			}
		}
		got := p.Results()
		p.Close()
		if len(got) != len(want) {
			t.Fatalf("batched round %d returned %d fields, want %d", round, len(got), len(want))
		}
		for i := range got {
			if len(got[i]) != len(want[i]) {
				t.Fatalf("batched round %d field %d returned %d spans, want %d", round, i, len(got[i]), len(want[i]))
			}
			for j := range got[i] {
				scoreDifference := math.Abs(got[i][j].Score - want[i][j].Score)
				maxScoreDifference = max(maxScoreDifference, scoreDifference)
				if got[i][j].Start != want[i][j].Start || got[i][j].End != want[i][j].End || got[i][j].Label != want[i][j].Label || (device == "cpu" && scoreDifference > 2e-3) || math.IsNaN(got[i][j].Score) || got[i][j].Score < 0 || got[i][j].Score > 1 {
					t.Fatalf("batched round %d field %d span %d differs: got=%#v want=%#v", round, i, j, got[i][j], want[i][j])
				}
			}
		}
		if round == 0 {
			firstForwards = work.Forwards.Load()
			if firstForwards != 1 || work.Rows.Load() < 4 {
				t.Fatalf("expected one native dispatch containing two long windows and short fields, forwards=%d rows=%d", firstForwards, work.Rows.Load())
			}
		} else if work.Forwards.Load() != firstForwards {
			t.Fatalf("cache replay dispatched native work: first=%d replay=%d", firstForwards, work.Forwards.Load())
		}
	}
	t.Logf("%s packed/scalar maximum span score delta %.9f", device, maxScoreDifference)
	for _, edited := range []string{
		longText + " Added a final continuation.",
		strings.Replace(longText, "here.", "here!", 1),
	} {
		before := work.Forwards.Load()
		beforeRows := work.Rows.Load()
		p, planErr := m.Plan(workCtx, []string{edited}, inference.Options{Partition: partition, Batching: true})
		if planErr != nil {
			t.Fatal(planErr)
		}
		for {
			done, stepErr := p.Step(workCtx)
			if stepErr != nil {
				p.Close()
				t.Fatal(stepErr)
			}
			if done {
				break
			}
		}
		got := p.Results()[0]
		p.Close()
		if work.Forwards.Load() != before+1 || work.Rows.Load() != beforeRows+1 {
			t.Fatalf("append or early edit did not reuse unchanged windows: input prefix=%q length=%d forwards delta=%d rows delta=%d", edited[:min(32, len(edited))], len(edited), work.Forwards.Load()-before, work.Rows.Load()-beforeRows)
		}
		fresh, detectErr := m.Detect(context.Background(), edited)
		if detectErr != nil || len(got) != len(fresh) {
			t.Fatalf("edited field differs from an independent scan: spans=%d fresh=%d err=%v", len(got), len(fresh), detectErr)
		}
		for i := range got {
			if got[i].Start != fresh[i].Start || got[i].End != fresh[i].End || got[i].Label != fresh[i].Label {
				t.Fatalf("edited field span %d differs: got=%#v fresh=%#v", i, got[i], fresh[i])
			}
		}
	}

	var cancellationWork inference.Work
	cancellationCtx, stop := context.WithCancel(inference.WithWork(context.Background(), &cancellationWork))
	p, err := m.Plan(cancellationCtx, []string{longText}, inference.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if done, stepErr := p.Step(cancellationCtx); stepErr != nil || done || cancellationWork.Forwards.Load() != 1 || p.Results() != nil {
		p.Close()
		t.Fatalf("first window did not yield with private partial results: done=%v err=%v forwards=%d", done, stepErr, cancellationWork.Forwards.Load())
	}
	stop()
	if done, stepErr := p.Step(cancellationCtx); stepErr == nil || done || p.Results() != nil || cancellationWork.Forwards.Load() != 1 {
		p.Close()
		t.Fatalf("cancelled plan continued native work: done=%v err=%v forwards=%d", done, stepErr, cancellationWork.Forwards.Load())
	}
	p.Close()
	if _, err := m.Detect(context.Background(), text); err != nil {
		t.Fatalf("cancellation poisoned the next scan: %v", err)
	}

	seamEmail := "bob.smith@example.com"
	seamPrefix := strings.Repeat(" hello", 3068) + " Please contact "
	native, ok := m.(*model)
	if !ok {
		t.Fatalf("expected native filter, got %T", m)
	}
	if nativeTokenCount(t, native, seamPrefix) >= 3072 || nativeTokenCount(t, native, seamPrefix+seamEmail) <= 3072 {
		t.Fatal("seam fixture no longer crosses the 3072-token ownership boundary")
	}
	seamText := seamPrefix + seamEmail + " at end." + strings.Repeat(" hello", 1400)
	seamSpans, err := m.Detect(context.Background(), seamText)
	if err != nil {
		t.Fatal(err)
	}
	foundSeam := false
	for _, span := range seamSpans {
		if span.Label == "private_email" && seamText[span.Start:span.End] == seamEmail {
			foundSeam = true
		}
	}
	if !foundSeam {
		t.Fatal("full-field decode lost an email crossing the stitched ownership seam")
	}

	shortFields := []string{"alice@", "example.com", "你好，请联系 bob@example.com。", "", "ordinary field"}
	p, err = m.Plan(context.Background(), shortFields, inference.Options{Batching: true})
	if err != nil {
		t.Fatal(err)
	}
	if done, stepErr := p.Step(context.Background()); stepErr != nil || !done {
		p.Close()
		t.Fatalf("short independent batch did not finish in one step: done=%v err=%v", done, stepErr)
	}
	isolated := p.Results()
	p.Close()
	for i, input := range shortFields {
		fresh, detectErr := m.Detect(context.Background(), input)
		if detectErr != nil || isolated[i] == nil || len(isolated[i]) != len(fresh) {
			t.Fatalf("short field %d lost isolation or empty slice: got=%#v fresh=%#v err=%v", i, isolated[i], fresh, detectErr)
		}
		for j := range fresh {
			if isolated[i][j].Start != fresh[j].Start || isolated[i][j].End != fresh[j].End || isolated[i][j].Label != fresh[j].Label {
				t.Fatalf("short field %d crossed context: got=%#v fresh=%#v", i, isolated[i][j], fresh[j])
			}
		}
	}
	p, err = m.Plan(context.Background(), []string{longText}, inference.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if done, stepErr := p.Step(context.Background()); stepErr != nil || done {
		p.Close()
		t.Fatalf("resource-lifecycle plan did not yield: done=%v err=%v", done, stepErr)
	}
	m.Close()
	if _, stepErr := p.Step(context.Background()); stepErr == nil || p.Results() != nil {
		t.Fatal("plan retained usable partial native state after model close")
	}
	p.Close()
	if _, err := m.Detect(context.Background(), text); err == nil {
		t.Fatal("closed model accepted a new detection")
	}
}

func nativeTokenCount(t *testing.T, m *model, text string) int {
	t.Helper()
	field := m.prepareField(m.ctx, unsafe.Pointer(unsafe.StringData(text)), uintptr(len(text)))
	runtime.KeepAlive(text)
	if field == 0 {
		t.Fatal(m.nativeError("seam fixture tokenization"))
	}
	defer m.freeField(field)
	var window nativeWindow
	if m.windowCount(field) != 1 || m.fieldWindow(field, 0, &window) != 0 {
		t.Fatal("seam token-count input must fit one native window")
	}
	return int(window.length)
}

var _ inference.Model = (*model)(nil)
