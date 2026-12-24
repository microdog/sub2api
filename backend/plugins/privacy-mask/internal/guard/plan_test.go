package guard

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

func finishGuardPlan(ctx context.Context, p inference.Plan) ([][]inference.Span, error) {
	defer p.Close()
	for {
		done, err := p.Step(ctx)
		if err != nil {
			return nil, err
		}
		if done {
			return p.Results(), nil
		}
	}
}

func runGuardTokens(ctx context.Context, r windowRunner, toks []token) ([]inference.Span, error) {
	p := &guardPlan{
		model:   &model{runner: r, device: "cpu"},
		fields:  []planField{{tokens: toks}},
		results: [][]inference.Span{{}},
	}
	results, err := finishGuardPlan(ctx, p)
	if err != nil {
		return nil, err
	}
	return results[0], nil
}

// Fixture token IDs are distinct, but each token occupies three source bytes.
const (
	idPrefix = 10 + iota
	idA
	idB
	idX
	idY
	idQ
)

func guardFixtureModel(r windowRunner, device string) *model {
	return &model{runner: r, device: device, tok: &tokenizer{special: []special{
		{text: "<p>", id: idPrefix}, {text: "<a>", id: idA}, {text: "<b>", id: idB},
		{text: "<x>", id: idX}, {text: "<y>", id: idY}, {text: "<q>", id: idQ},
	}}}
}

func scanGuardFixture(t *testing.T, m *model, opts inference.Options, texts ...string) [][]inference.Span {
	t.Helper()
	p, err := m.Plan(context.Background(), texts, opts)
	if err != nil {
		t.Fatal(err)
	}
	results, err := finishGuardPlan(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	return results
}

func TestGuardPlanWindowCacheReusesAppendEditAndOffsets(t *testing.T) {
	const seam = window - overlap/2
	head := "<p>" + strings.Repeat("<a>", seam-2) + "<x><y>" + strings.Repeat("<b>", window-seam-2) + "<q>"
	base := head + strings.Repeat("<b>", stride+10)
	calls := 0
	r := windowFunc(func(ids []int64) ([]float32, error) {
		calls++
		out := make([]float32, len(ids)*labelCount)
		first := ids[1] == idPrefix
		for i, id := range ids {
			switch {
			case first && id == idX:
				out[i*labelCount+1] = 9
			case !first && id == idY:
				out[i*labelCount+2] = 0.01 // score must survive caching exactly
			case first && (id == idY || id == idQ), !first && id == idX:
				out[i*labelCount+3] = 20 // never wins ownership of the seam
			}
		}
		return out, nil
	})
	m := guardFixtureModel(r, "cpu")
	t.Cleanup(m.Close)
	scan := func(text, partition string, forwards int) []inference.Span {
		t.Helper()
		before := calls
		spans := scanGuardFixture(t, m, inference.Options{Partition: partition}, text)[0]
		if calls-before != forwards {
			t.Fatalf("got %d native invocations, want %d for partition %q", calls-before, forwards, partition)
		}
		return spans
	}
	want := scan(base, "tenant-a", 3)
	if len(want) != 1 || want[0].Start != 3*(seam-1) || want[0].End != 3*(seam+1) || want[0].Label != "email" || want[0].Score >= 0.1 {
		t.Fatalf("wrong original seam span: %+v", want)
	}
	for name, got := range map[string][]inference.Span{
		"append":         scan(base+"<b>", "tenant-a", 1),
		"interior edit":  scan(base[:300]+"<b>"+base[303:], "tenant-a", 1),
		"another tenant": scan(base, "tenant-b", 3),
		"no partition":   scan(base, "", 3),
	} {
		if !slices.Equal(got, want) {
			t.Fatalf("%s changed seam span: got %+v, want %+v", name, got, want)
		}
	}
	shifted := want[0]
	shifted.Start++
	shifted.End++
	if got := scan("\t"+base, "tenant-a", 0); !slices.Equal(got, []inference.Span{shifted}) {
		t.Fatalf("cached offsets must be derived from current tokens: %+v", got)
	}
	terminal := scan(head, "tenant-a", 0)
	if len(terminal) != 3 || terminal[2].Start != 3*(window-1) || terminal[2].End != 3*window || terminal[2].Label != "phone" {
		t.Fatalf("cache omitted tokens in an overlap that became terminal: %+v", terminal)
	}
}

type fixtureBatchRunner struct {
	buffers [guardBatchRows][positions * labelCount]float32
	outputs [guardBatchRows][]float32
	calls   []int
	fill    func(ids []int64, logits []float32, batch [][]int64)
	after   func()
}

func (r *fixtureBatchRunner) run(ids []int64) ([]float32, error) {
	rows, err := r.runBatch([][]int64{ids})
	return rows[0], err
}

func (r *fixtureBatchRunner) runBatch(batch [][]int64) ([][]float32, error) {
	r.calls = append(r.calls, len(batch))
	for i, ids := range batch {
		row := r.buffers[i][:len(ids)*labelCount]
		clear(row)
		r.fill(ids, row, batch)
		r.outputs[i] = row
	}
	if r.after != nil {
		r.after()
	}
	return r.outputs[:len(batch)], nil
}

func (r *fixtureBatchRunner) close() { clear(r.buffers[:]) }

func fixtureEmail(ids []int64, logits []float32, _ [][]int64) {
	for i, id := range ids {
		switch id {
		case idX:
			logits[i*labelCount+1] = 9
		case idY:
			logits[i*labelCount+2] = 8
		}
	}
}

func TestGuardPlanBatchInterleavesAndKeepsFieldsSeparate(t *testing.T) {
	const seam = window - overlap/2
	long := "<p>" + strings.Repeat("<a>", seam-2) + "<x><y>" + strings.Repeat("<b>", window-seam+5)
	r := &fixtureBatchRunner{fill: fixtureEmail}
	m := guardFixtureModel(r, "nvidia")
	t.Cleanup(m.Close)
	ctx := context.Background()
	opts := inference.Options{Batching: true}
	p, err := m.Plan(ctx, []string{"<x>", " ", "<y><y>", "<p><x>", long}, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if done, err := p.Step(ctx); done || err != nil || p.Results() != nil || !slices.Equal(r.calls, []int{4}) {
		t.Fatalf("first step done=%v error=%v results=%v forwards=%v", done, err, p.Results(), r.calls)
	}
	// This overwrites all four native output rows before the original plan
	// resumes. Its spans must already be independent of those buffers.
	scanGuardFixture(t, m, opts, "<q>", "<a>", "<q>", "<q>")
	if done, err := p.Step(ctx); !done || err != nil || !slices.Equal(r.calls, []int{4, 4, 1}) {
		t.Fatalf("last step done=%v error=%v forwards=%v", done, err, r.calls)
	}
	p.Close()
	m.Close()
	results := p.Results()
	if len(results) != 5 || results[1] == nil || len(results[1]) != 0 {
		t.Fatalf("missing empty field result: %+v", results)
	}
	for i, want := range map[int][2]int{0: {0, 3}, 2: {0, 6}, 3: {3, 6}, 4: {3 * (seam - 1), 3 * (seam + 1)}} {
		got := results[i]
		if len(got) != 1 || got[0].Start != want[0] || got[0].End != want[1] || got[0].Label != "email" {
			t.Fatalf("field %d: want email at %v, got %+v", i, want, got)
		}
	}
}

func TestGuardPlanBatchGPUReusesUnchangedLongWindows(t *testing.T) {
	long := "<p>" + strings.Repeat("<a>", stride-1) + "<b>" + strings.Repeat("<a>", stride-1) +
		"<q>" + strings.Repeat("<a>", stride-1) + "<x>" + strings.Repeat("<a>", window)
	r := &fixtureBatchRunner{fill: fixtureEmail}
	m := guardFixtureModel(r, "intel")
	t.Cleanup(m.Close)
	opts := inference.Options{Partition: "tenant-a", Batching: true}
	original := scanGuardFixture(t, m, opts, long)[0]
	appended := scanGuardFixture(t, m, opts, long+"<b>")[0]
	if !slices.Equal(r.calls, []int{4, 1, 1}) {
		t.Fatalf("want a packed cold prefix and only the changed terminal window on append: %v", r.calls)
	}
	if len(original) != 1 || original[0].Start != 9*stride || original[0].End != 9*stride+3 ||
		original[0].Label != "email" || !slices.Equal(original, appended) {
		t.Fatalf("unexpected spans before/after append: %+v / %+v", original, appended)
	}
}

func TestGuardPlanBatchCPUCachePreservesQuantizationContext(t *testing.T) {
	r := &fixtureBatchRunner{fill: func(ids []int64, row []float32, batch [][]int64) {
		if ids[1] == idX {
			label := 1
			if batch[len(batch)-1][1] == idQ {
				label = 3 // stand in for another row changing the activation scale
			}
			row[labelCount+label] = 10
		}
	}}
	m := guardFixtureModel(r, "cpu")
	t.Cleanup(m.Close)
	opts := inference.Options{Partition: "tenant-a", Batching: true}
	for _, tc := range []struct {
		texts []string
		field int
		label string
		calls int
	}{
		{[]string{"<x>", "<q>"}, 0, "phone", 1},
		{[]string{"<x>", "<q>"}, 0, "phone", 1},
		{[]string{"<x>", "<b>"}, 0, "email", 2},
		{[]string{"<q>", "<x>"}, 1, "email", 3},
		{[]string{"<x>"}, 0, "email", 4},
	} {
		got := scanGuardFixture(t, m, opts, tc.texts...)[tc.field]
		if len(got) != 1 || got[0].Label != tc.label || len(r.calls) != tc.calls {
			t.Fatalf("%v: got spans %+v and forwards %v, want label %s after %d forwards", tc.texts, got, r.calls, tc.label, tc.calls)
		}
	}
	if !slices.Equal(r.calls, []int{2, 2, 2, 1}) {
		t.Fatalf("CPU cache changed the native batch context: %v", r.calls)
	}
}

func TestGuardPlanTokenizesFieldsWhenScheduled(t *testing.T) {
	r := &fixtureBatchRunner{fill: fixtureEmail}
	m := guardFixtureModel(r, "cpu")
	t.Cleanup(m.Close)
	ctx := context.Background()
	p, err := m.Plan(ctx, []string{"<x>", strings.Repeat("<p>", maxTokens+1)}, inference.Options{})
	if err != nil {
		t.Fatalf("admission must not tokenize the later field: %v", err)
	}
	defer p.Close()
	if done, err := p.Step(ctx); done || err != nil || !slices.Equal(r.calls, []int{1}) {
		t.Fatalf("first field: done=%v error=%v forwards=%v", done, err, r.calls)
	}
	if done, err := p.Step(ctx); done || !errors.Is(err, errTokenLimit) || p.Results() != nil || len(r.calls) != 1 {
		t.Fatalf("oversized field: done=%v error=%v results=%v forwards=%v", done, err, p.Results(), r.calls)
	}
}

func TestGuardPlanBatchCacheYieldsBetweenWindowSets(t *testing.T) {
	r := &fixtureBatchRunner{fill: fixtureEmail}
	m := guardFixtureModel(r, "cpu")
	t.Cleanup(m.Close)
	opts := inference.Options{Partition: "tenant-a", Batching: true}
	texts := []string{"<x>", "<y>", "<q>", "<p>", "<x><y>"}
	scanGuardFixture(t, m, opts, texts...)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, err := m.Plan(ctx, texts, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if done, err := p.Step(ctx); done || err != nil || p.Results() != nil || !slices.Equal(r.calls, []int{4, 1}) {
		t.Fatalf("cached window set: done=%v error=%v results=%v forwards=%v", done, err, p.Results(), r.calls)
	}
	cancel()
	if done, err := p.Step(ctx); done || !errors.Is(err, context.Canceled) || p.Results() != nil || len(r.calls) != 2 {
		t.Fatalf("canceled cached plan: done=%v error=%v results=%v forwards=%v", done, err, p.Results(), r.calls)
	}
}

func TestGuardPlanBatchCancellationDoesNotPublish(t *testing.T) {
	r := &fixtureBatchRunner{fill: fixtureEmail}
	m := guardFixtureModel(r, "nvidia")
	t.Cleanup(m.Close)
	opts := inference.Options{Partition: "tenant-a", Batching: true}
	texts := []string{"<x>", "<y>"}
	for _, duringForward := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		p, err := m.Plan(ctx, texts, opts)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		wantCalls := 0
		if duringForward {
			r.after = cancel
			wantCalls = 1
		} else {
			cancel()
		}
		done, err := p.Step(ctx)
		cancel()
		r.after = nil
		if done || !errors.Is(err, context.Canceled) || p.Results() != nil || len(r.calls) != wantCalls {
			p.Close()
			t.Fatalf("during forward=%v: done=%v error=%v results=%v forwards=%v", duringForward, done, err, p.Results(), r.calls)
		}
		p.Close()
	}
	got := scanGuardFixture(t, m, opts, texts...)
	if len(got[0]) != 1 || len(got[1]) != 1 || !slices.Equal(r.calls, []int{2, 2}) {
		t.Fatalf("canceled call leaked cached work: results=%v forwards=%v", got, r.calls)
	}
}
