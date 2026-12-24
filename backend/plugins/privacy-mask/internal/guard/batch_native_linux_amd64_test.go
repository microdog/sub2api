//go:build linux && amd64

package guard

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNativeBatchIndependentRows(t *testing.T) {
	root := os.Getenv("PRIVACY_TEST_ROOT")
	device := os.Getenv("PRIVACY_TEST_DEVICE")
	if root == "" || device == "" {
		t.Skip("set PRIVACY_TEST_ROOT and PRIVACY_TEST_DEVICE for pinned real-device acceptance")
	}
	dir := filepath.Join(root, "guard")
	r, err := openNative(dir, device, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.close)
	batch, ok := r.(batchWindowRunner)
	if !ok {
		t.Fatalf("native runner %T does not support batching", r)
	}
	assertLazy := func() {
		t.Helper()
		switch native := r.(type) {
		case *ortRunner:
			if native.batch != nil {
				t.Fatal("batch allocated before first valid batch call")
			}
		case *ovRunner:
			if native.batch != nil {
				t.Fatal("batch compiled before first valid batch call")
			}
		}
	}
	assertLazy()
	for _, invalid := range [][][]int64{nil, {{0, 2}}, {{0, 2}, nil}, {{0, 2}, {0, 4}}, {{0, 2}, {2, 0, 2}}, {{0, 2}, {0, 2}, {0, 2}, {0, 2}, {0, 2}}} {
		if _, err := batch.runBatch(invalid); err == nil {
			t.Fatal("accepted invalid native batch")
		}
	}
	assertLazy()
	data, err := verifiedTokenizer(dir)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := loadTokenizer(data)
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{
		"",
		"Contact Alice at alice@example.com.",
		"The server uses 192.0.2.44. Please call +1 212 555 0199 tomorrow. " + strings.Repeat("hello world ", 6),
	}
	rows := make([][]int64, len(texts)+1)
	want := make([][]float32, len(rows))
	for i, text := range texts {
		tokens, err := tok.encode(context.Background(), text)
		if err != nil {
			t.Fatal(err)
		}
		rows[i] = []int64{0}
		for _, token := range tokens[:min(len(tokens), positions-2)] {
			rows[i] = append(rows[i], int64(token.id))
		}
		rows[i] = append(rows[i], 2)
	}
	// Exercise the exact static graph width and the dynamic CPU max-width path,
	// while keeping this row independent from the tokenizer's text fixture.
	full := make([]int64, positions)
	full[0], full[positions-1] = 0, 2
	for i := range positions - 2 {
		full[i+1] = rows[1][1+i%max(1, len(rows[1])-2)]
	}
	rows[len(rows)-1] = full
	for i, row := range rows {
		out, err := r.run(row)
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != len(row)*labelCount || !finiteLogits(out) {
			t.Fatal("invalid scalar output")
		}
		want[i] = slices.Clone(out)
	}
	assertLazy()
	maxDifference := 0.0
	for _, order := range [][]int{{0, 1, 2, 3}, {3, 1, 0}, {2, 0}, {1, 3, 0, 2}, {0, 1}} {
		inputs := make([][]int64, len(order))
		for i, index := range order {
			inputs[i] = rows[index]
		}
		out, err := batch.runBatch(inputs)
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != len(inputs) {
			t.Fatal("batch output row count differs")
		}
		for i, index := range order {
			if len(out[i]) != len(want[index]) || !finiteLogits(out[i]) {
				t.Fatalf("invalid packed output in row %d", i)
			}
			for j, expected := range want[index] {
				maxDifference = max(maxDifference, math.Abs(float64(out[i][j]-expected)))
			}
		}
		// Outputs alias the runner until the next forward. Compare equal-sized
		// prefixes so different sequence lengths alone cannot pass this check.
		n := min(len(out[0]), len(out[1]))
		if slices.Equal(out[0][:n], out[1][:n]) {
			t.Fatal("packed active rows produced indistinguishable logits")
		}
		saved := make([][]float32, len(out))
		for i := range out {
			saved[i] = slices.Clone(out[i])
		}
		repeat, err := batch.runBatch(inputs)
		if err != nil {
			t.Fatal(err)
		}
		for i := range saved {
			if !slices.Equal(saved[i], repeat[i]) {
				t.Fatalf("packed output is not repeatable in row %d", i)
			}
		}
		assertNativeBatchShape(t, r, inputs)
	}
	// Batched sessions must preserve the already verified singleton path.
	for i := range rows {
		out, err := r.run(rows[i])
		if err != nil || !slices.Equal(out, want[i]) {
			t.Fatalf("singleton changed after batching: %v", err)
		}
	}
	t.Logf("device=%s independent lengths=%v maximum scalar/packed logit difference=%g", device,
		[]int{len(rows[0]), len(rows[1]), len(rows[2]), len(rows[3])}, maxDifference)
	if device != "cpu" && maxDifference > 0.1 {
		t.Fatalf("packed logits differ by %g on %s", maxDifference, device)
	}
	r.close()
	r.close()
	if _, err := batch.runBatch(rows[:2]); err == nil {
		t.Fatal("batch accepted after close")
	}
	if _, err := r.run(rows[0]); err == nil {
		t.Fatal("singleton accepted after close")
	}
}

func assertNativeBatchShape(t *testing.T, runner windowRunner, rows [][]int64) {
	t.Helper()
	count, width := len(rows), 0
	for _, row := range rows {
		width = max(width, len(row))
	}
	var ids, mask []int64
	switch r := runner.(type) {
	case *ortRunner:
		if r.static {
			count, width = guardBatchRows, positions
			if r.batch.session == r.session {
				t.Fatal("CUDA batch reused singleton session")
			}
		}
		if r.batch.count != count || r.batch.width != width {
			t.Fatal("native tensor batch dimensions differ")
		}
		ids, mask = r.batch.input[0][:count*width], r.batch.input[1][:count*width]
	case *ovRunner:
		count, width = guardBatchRows, positions
		if r.batch.model == r.model || r.batch.request == r.request {
			t.Fatal("Intel batch reused singleton model or request")
		}
		ids, mask = r.batch.ids, r.batch.mask
		if len(r.batch.output) != count*width*labelCount {
			t.Fatal("Intel tensor batch has wrong size")
		}
	}
	for i := range count {
		input := []int64{0, 2}
		if i < len(rows) {
			input = rows[i]
		}
		for j := range width {
			wantID, wantMask := int64(pad), int64(0)
			if j < len(input) {
				wantID, wantMask = input[j], 1
			}
			if ids[i*width+j] != wantID || mask[i*width+j] != wantMask {
				t.Fatalf("incorrect padding or mask at row %d column %d", i, j)
			}
		}
	}
}

func TestNativeBatchRejectsUnpinnedGraph(t *testing.T) {
	if _, err := staticBatchGraph([]byte("unverified graph")); err == nil {
		t.Fatal("accepted graph without pinned digest")
	}
}
