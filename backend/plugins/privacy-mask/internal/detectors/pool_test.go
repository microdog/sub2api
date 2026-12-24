package detectors

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

// One dispatch is held until a later request is waiting at the model. No
// scheduler timing or sleeps are required to establish the order of arrivals.
type gatedModel struct {
	inference.Model
	started chan struct{}
	release chan struct{}
	steps   chan string
	closed  chan string
}

func (m *gatedModel) Plan(_ context.Context, texts []string, _ inference.Options) (inference.Plan, error) {
	return &gatedPlan{model: m, text: texts[0]}, nil
}

func (m *gatedModel) Close() { close(m.closed) }

type gatedPlan struct {
	model *gatedModel
	text  string
	step  int
}

func (p *gatedPlan) Step(context.Context) (bool, error) {
	p.step++
	p.model.steps <- p.text
	if p.text == "long" && p.step == 1 {
		close(p.model.started)
		<-p.model.release
		return false, nil
	}
	return true, nil
}

func (p *gatedPlan) Results() [][]inference.Span {
	return [][]inference.Span{{{Start: 0, End: len(p.text), Label: "private_person", Score: .95}}}
}

func (p *gatedPlan) Close() { p.model.closed <- p.text }

func TestShortScanYieldsBehindOnlyOneWindow(t *testing.T) {
	for _, cancelLong := range []bool{false, true} {
		m := &gatedModel{started: make(chan struct{}), release: make(chan struct{}), steps: make(chan string, 4), closed: make(chan string, 2)}
		p := &Pool{workers: make(map[string]chan *batch), stop: make(chan struct{}), generation: inference.Generation("cpu")}
		p.start(inference.Guard, m)
		ctx, cancel := context.WithCancel(t.Context())
		response := make(chan error, 1)
		go func() {
			_, err := p.Scan(ctx, inference.Request{Models: []string{inference.Guard}, Texts: []string{"long"}})
			response <- err
		}()
		<-m.started
		short := &batch{ctx: t.Context(), texts: []string{"short"}, done: make(chan outcome, 1)}
		p.workers[inference.Guard] <- short
		if cancelLong {
			cancel()
			select {
			case err := <-response:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled caller: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("caller waited on a cancelled kernel")
			}
		}
		close(m.release)
		got := <-short.done
		if got.err != nil || len(got.spans) != 1 || len(got.spans[0]) != 1 || got.spans[0][0].End != 5 {
			t.Fatalf("short scan result: %+v", got)
		}
		if !cancelLong {
			if err := <-response; err != nil {
				t.Fatal(err)
			}
		}
		cancel()
		p.Close()
		want := []string{"long", "short"}
		if !cancelLong {
			want = append(want, "long")
		}
		if len(m.steps) != len(want) || len(m.closed) != 2 {
			t.Fatalf("steps=%d closed=%d cancelled=%v", len(m.steps), len(m.closed), cancelLong)
		}
		for _, s := range want {
			if next := <-m.steps; next != s {
				t.Fatalf("ran %s while %s was due", next, s)
			}
		}
		if _, err := p.Generation(t.Context(), []string{inference.Guard}); err == nil {
			t.Fatal("closed pool authorized cached hits")
		}
	}
}
