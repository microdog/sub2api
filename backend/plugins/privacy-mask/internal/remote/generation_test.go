package remote

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

func TestGenerationBindsHitsAndMissesToLiveReplicas(t *testing.T) {
	var calls atomic.Int32
	scan := scannerFunc(func(_ context.Context, r inference.Request) ([]inference.Result, error) {
		calls.Add(1)
		if !r.Batching || r.Partition != strings.Repeat("b", 64) {
			t.Error("lost batching or cache partition across HTTPS")
		}
		return fixtureResults(r), nil
	})
	cpu := fixtureHandler(t, scan)
	gpu, err := NewHandler(scan, testToken, "nvidia", []string{inference.Guard})
	if err != nil {
		t.Fatal(err)
	}
	var replica atomic.Pointer[Handler]
	replica.Store(cpu)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		replica.Load().ServeHTTP(w, r)
	}))
	defer ts.Close()
	c := trustedClient(t, ts, "")
	ctx := t.Context()
	r := testRequest
	r.Partition, r.Batching = strings.Repeat("b", 64), true
	r.Generation, err = c.Generation(ctx, r.Models)
	if err != nil || r.Generation != inference.Generation("cpu") || calls.Load() != 0 {
		t.Fatalf("generation lookup unexpectedly scanned or failed: %v", err)
	}
	if _, err := c.Scan(ctx, r); err != nil {
		t.Fatal(err)
	}
	replica.Store(gpu)
	if _, err := c.Generation(ctx, r.Models); err == nil {
		t.Fatal("a cache hit could bypass a missing model")
	}
	r.Models = []string{inference.Guard}
	if _, err := c.Scan(ctx, r); err == nil || calls.Load() != 1 {
		t.Fatal("a different device accepted a stale cache generation")
	}
	gpu.Drain()
	if _, err := c.Generation(ctx, r.Models); err == nil {
		t.Fatal("a draining worker authorized cache reuse")
	}
}

func TestGenerationRefusesUnauthenticatedOrUnverifiedPeers(t *testing.T) {
	h := fixtureHandler(t, scannerFunc(func(context.Context, inference.Request) ([]inference.Result, error) {
		t.Error("lookup reached model")
		return nil, nil
	}))
	r := httptest.NewRequest(http.MethodHead, "/v1/detect", nil)
	r.Header.Set(modelsHeader, inference.Guard)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || w.Header().Get(generationHeader) != "" {
		t.Fatal("unauthenticated lookup returned a generation")
	}
	for _, g := range []string{"", "not-a-generation", strings.Repeat("C", 64), strings.Repeat("0", 63)} {
		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(generationHeader, g)
			writeJSON(w, 200, response{Results: fixtureResults(testRequest)})
		}))
		c := trustedClient(t, ts, "")
		if _, err := c.Generation(t.Context(), testRequest.Models); !errors.Is(err, errUnavailable) || !strings.Contains(err.Error(), "invalid generation header") {
			t.Errorf("accepted malformed generation: %v", err)
		}
		req := testRequest
		req.Generation = inference.Generation("cpu")
		if _, err := c.Scan(t.Context(), req); !errors.Is(err, errUnavailable) || !strings.Contains(err.Error(), "generation mismatch") {
			t.Errorf("accepted results from an unverified generation: %v", err)
		}
		ts.Close()
	}
}
