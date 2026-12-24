package guard

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

// Two windows disagree in the overlap; the most central observation wins.
// A weak I-email on the second window must extend the span with its score.
func TestOverlapDecodesOneSpanWithoutThreshold(t *testing.T) {
	const seam = window - overlap/2
	tokens := make([]token, positions+2)
	for i := range tokens {
		tokens[i] = token{id: 10 + i, start: 3 * i, end: 3 * (i + 1)}
	}
	r := windowFunc(func(ids []int64) ([]float32, error) {
		out := make([]float32, len(ids)*labelCount)
		for i, id := range ids {
			switch {
			case id == 10+seam-1 && ids[1] == 10:
				out[i*labelCount+1] = 8 // B-email in the first window
			case id == 10+seam && ids[1] != 10:
				out[i*labelCount+2] = 0.01 // below even the old adapter's floor
			}
		}
		return out, nil
	})
	spans, err := runGuardTokens(context.Background(), r, tokens)
	if err != nil {
		t.Fatal(err)
	}
	if len(spans) != 1 || spans[0].Start != 3*(seam-1) || spans[0].End != 3*(seam+1) || spans[0].Label != "email" {
		t.Fatalf("unexpected seam span: %+v", spans)
	}
	want := 1 / (1 + 20*math.Exp(-float64(float32(0.01))))
	if math.Abs(spans[0].Score-want) > 1e-10 {
		t.Fatalf("span score %g, want %g", spans[0].Score, want)
	}
}

func TestFullTerminalWindowIsNotRunTwice(t *testing.T) {
	text := make([]token, window)
	for i := range text {
		text[i] = token{10 + i, i, i + 1}
	}
	r := windowFunc(func(ids []int64) ([]float32, error) {
		if ids[1] != 10 {
			return nil, errors.New("terminal overlap was submitted again")
		}
		out := make([]float32, len(ids)*labelCount)
		out[(len(ids)-2)*labelCount+1] = 8
		return out, nil
	})
	spans, err := runGuardTokens(context.Background(), r, text)
	if err != nil || len(spans) != 1 || spans[0].Start != window-1 || spans[0].End != window {
		t.Fatalf("terminal span %+v, error %v", spans, err)
	}
}

func TestSpanLimitFailsClosed(t *testing.T) {
	tokens := make([]token, inference.MaxSpans+1)
	for i := range tokens {
		tokens[i] = token{10, i, i + 1}
	}
	r := windowFunc(func(ids []int64) ([]float32, error) {
		out := make([]float32, len(ids)*labelCount)
		for i := range ids {
			out[i*labelCount+1] = 2
		}
		return out, nil
	})
	if spans, err := runGuardTokens(context.Background(), r, tokens); spans != nil || err == nil {
		t.Fatalf("got %d spans and error %v, want no partial result and an error", len(spans), err)
	}
}

func TestInvalidWindowDiscardsEarlierSpans(t *testing.T) {
	tokens := make([]token, positions+2)
	for i := range tokens {
		tokens[i] = token{10 + i, i, i + 1}
	}
	for _, tc := range []struct {
		name string
		fail func([]float32) ([]float32, error)
	}{
		{"native failure", func([]float32) ([]float32, error) { return nil, errors.New("inference failed") }},
		{"short output", func(out []float32) ([]float32, error) { return out[:len(out)-1], nil }},
		{"non-finite", func(out []float32) ([]float32, error) { out[0] = float32(math.NaN()); return out, nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := windowFunc(func(ids []int64) ([]float32, error) {
				out := make([]float32, len(ids)*labelCount)
				out[labelCount+1] = 10
				if ids[1] != 10 {
					return tc.fail(out)
				}
				return out, nil
			})
			if spans, err := runGuardTokens(context.Background(), r, tokens); spans != nil || err == nil {
				t.Fatalf("got spans %+v and error %v, want no partial result and an error", spans, err)
			}
		})
	}
}

type windowFunc func([]int64) ([]float32, error)

func (f windowFunc) run(ids []int64) ([]float32, error) { return f(ids) }
func (f windowFunc) close()                             {}

func TestMountedGuardAsset(t *testing.T) {
	runtimeDir, models := t.TempDir(), t.TempDir()
	weight := filepath.Join(models, "model.onnx")
	if err := os.WriteFile(weight, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(weight, filepath.Join(runtimeDir, "model.onnx")); err != nil {
		t.Fatal(err)
	}
	pinned := asset{"model.onnx", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
	if err := verifyAssets(runtimeDir, pinned); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(weight, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyAssets(runtimeDir, pinned); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected mutated model to fail verification, got %v", err)
	}
}

func TestNativeGuard(t *testing.T) {
	root, device := os.Getenv("PRIVACY_TEST_ROOT"), os.Getenv("PRIVACY_TEST_DEVICE")
	if root == "" || device == "" {
		t.Skip("set PRIVACY_TEST_ROOT and PRIVACY_TEST_DEVICE for native inference")
	}
	t.Run("tokenizer", func(t *testing.T) {
		b, err := verifiedTokenizer(filepath.Join(root, "guard"))
		if err != nil {
			t.Fatal(err)
		}
		tok, err := loadTokenizer(b)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			text string
			want []token
		}{
			{"é e\u0301 ＡＢＣ", []token{{357, 0, 2}, {357, 3, 4}, {17682, 7, 16}}},
			{"<s>hi</s> <mask> x <mask>", []token{{0, 0, 3}, {1054, 3, 5}, {2, 5, 9}, {40002, 9, 16}, {861, 17, 18}, {40002, 18, 25}}},
			{"1 2 3  4\u00a05", []token{{102, 0, 1}, {6, 1, 2}, {111, 2, 3}, {6, 3, 4}, {132, 4, 5}, {6, 5, 6}, {6, 6, 7}, {192, 7, 8}, {6, 8, 10}, {181, 10, 11}}},
		} {
			got, err := tok.encode(context.Background(), tc.text)
			if err != nil || !slices.Equal(got, tc.want) {
				t.Errorf("token IDs or source offsets: got %+v, want %+v, error %v", got, tc.want, err)
			}
		}
		text := strings.Repeat("<s>", maxTokens+1)
		if got, err := tok.encode(context.Background(), text); got != nil || !errors.Is(err, errTokenLimit) {
			t.Fatalf("token limit: got %d tokens and error %v", len(got), err)
		}
	})

	m, err := Open(root, device, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	for _, tc := range []struct {
		name, text string
		want       map[string]string
	}{
		{"Chinese", "请联系张伟，电话 13812345678，邮箱 zhangwei@example.com，收货地址：北京市海淀区中关村大街 27 号。", map[string]string{
			"张伟": "private_person", "13812345678": "phone", "zhangwei@example.com": "email", "北京市海淀区中关村大街 27 号": "private_address",
		}},
		{"English", "Contact Jane Doe at jane.doe@example.org or +1 415-555-0132. Server 10.0.3.17, api_key = \"q7Vt2LmX9pRk4sWz8bNc3yHd6fJg1aE5\"", map[string]string{
			"Jane Doe": "private_person", "jane.doe@example.org": "email", "+1 415-555-0132": "phone", "10.0.3.17": "ip_address", "q7Vt2LmX9pRk4sWz8bNc3yHd6fJg1aE5": "common_secret",
		}},
		{"TwoWindows", strings.Repeat("the ", 445) + "Contact Jane Doe at jane.doe@example.org." + strings.Repeat(" the", 140), map[string]string{
			"jane.doe@example.org": "email",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spans, err := m.Detect(context.Background(), tc.text)
			if err != nil {
				t.Fatal(err)
			}
			for text, label := range tc.want {
				start := strings.Index(tc.text, text)
				if !slices.ContainsFunc(spans, func(s inference.Span) bool {
					return s.Start == start && s.End == start+len(text) && s.Label == label && s.Score >= 0.8 && s.Score <= 1
				}) {
					t.Errorf("missing scored %s span [%d,%d); all spans: %+v", label, start, start+len(text), spans)
				}
			}
		})
	}
	m.Close()
	if spans, err := m.Detect(context.Background(), "This must not reach native inference"); spans != nil || err == nil {
		t.Fatalf("closed model returned spans %+v and error %v", spans, err)
	}
}
