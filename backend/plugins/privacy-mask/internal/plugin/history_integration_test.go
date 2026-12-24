//go:build linux && amd64 && !privacy_portable

package plugin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/detectors"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/remote"
	"github.com/stretchr/testify/require"
)

// This opt-in workload drives actual plugin streams, not just the model. The
// memory host models persistent KV across fresh plugin instances; its latency
// does not include a production broker, Redis or network. Do not use real text.
func TestNativeHistoryWorkloads(t *testing.T) {
	model, root, device := os.Getenv("PRIVACY_HISTORY_MODEL"), os.Getenv("PRIVACY_TEST_ROOT"), os.Getenv("PRIVACY_TEST_DEVICE")
	if model == "" {
		t.Skip("set PRIVACY_HISTORY_MODEL, PRIVACY_TEST_ROOT and PRIVACY_TEST_DEVICE for native history measurements")
	}
	require.Contains(t, []string{inference.Guard, inference.Filter}, model)
	var active atomic.Pointer[inference.Work]
	mode := "internal"
	if device == "cpu" && os.Getenv("PRIVACY_HISTORY_EXTERNAL") != "1" {
		old := assetRoot
		assetRoot = root
		t.Cleanup(func() { assetRoot = old })
	} else {
		mode = "external"
		pool, err := detectors.Open(t.Context(), root, device, 0, []string{model})
		require.NoError(t, err)
		t.Cleanup(pool.Close)
		handler, err := remote.NewHandler(pool, fixtureToken, device, []string{model})
		require.NoError(t, err)
		// Limit requests in the test ingress to the worker's admission limit.
		// Eight callers still exercise plugin-side coalescing before the wire.
		limit := make(chan struct{}, 4)
		useInferenceEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			limit <- struct{}{}
			defer func() { <-limit }()
			if work := active.Load(); work != nil {
				r = r.WithContext(inference.WithWork(r.Context(), work))
			}
			handler.ServeHTTP(w, r)
		}))
	}
	trials := 1
	if s := os.Getenv("PRIVACY_HISTORY_RUNS"); s != "" {
		var err error
		trials, err = strconv.Atoi(s)
		require.NoError(t, err)
		require.Positive(t, trials)
	}
	fields, words, appended, short := 3, 900, 128, 16
	if model == inference.Filter {
		words, appended = 144, 32
	}
	if os.Getenv("PRIVACY_HISTORY_FULL") == "1" {
		fields, words, appended, short = 40, 12500, 2000, 256
	}
	const policy = `{"personal":true,"secrets":true,"words":["project-nightjar"]}`
	start := func(host *memoryHost) *Server {
		s := modelServer(t, mode, policy, model)
		s.host = host
		// Exclude model and transport cold start. The warm-up bypasses caches.
		_, err := s.config.Load().detect(t.Context(), []string{"Please contact Jane Doe."}, nil)
		require.NoError(t, err)
		return s
	}
	set := func(s *Server, cache string, batching bool) {
		cfg := s.config.Load().config
		m := *cfg.Inference
		m.Batching, m.TimeoutMS = batching, 120000
		cfg.Inference, cfg.CacheMode = &m, cache
		raw, err := json.Marshal(cfg)
		require.NoError(t, err)
		resp, err := s.ApplyConfig(t.Context(), &pluginv1.ApplyConfigRequest{ConfigJson: raw})
		require.NoError(t, err)
		require.True(t, resp.Applied, resp.Message)
	}
	host := newMemoryHost()
	s := start(host)
	replica := start(host)
	set(replica, "shared", false)
	samples := make(map[string][]time.Duration)
	for trial := range trials {
		user := int64(trial + 1)
		run := func(name string, server *Server, bodies ...[]byte) ([][32]byte, int64) {
			t.Helper()
			w := new(inference.Work)
			active.Store(w)
			ctx := inference.WithWork(t.Context(), w)
			digests, durations, errs := make([][32]byte, len(bodies)), make([]time.Duration, len(bodies)), make([]error, len(bodies))
			var g sync.WaitGroup
			begin := make(chan struct{})
			for i, body := range bodies {
				g.Go(func() {
					<-begin
					t0 := time.Now()
					digests[i], errs[i] = historyStream(ctx, server, body, user)
					durations[i] = time.Since(t0)
				})
			}
			t0 := time.Now()
			close(begin)
			g.Wait()
			wall := time.Since(t0)
			active.Store(nil)
			for _, err := range errs {
				require.NoError(t, err, name)
			}
			samples[name] = append(samples[name], durations...)
			// Unlike ru_maxrss, VmHWM describes only this executable's address
			// space, not a larger launcher that ran before execve.
			status, err := os.ReadFile("/proc/self/status")
			require.NoError(t, err)
			_, rss, _ := bytes.Cut(status, []byte("\nVmHWM:"))
			var peakKiB int64
			_, err = fmt.Sscanf(string(rss), "%d kB", &peakKiB)
			require.NoError(t, err)
			t.Logf("%s %s %s wall=%s calls=%d rows=%d model_tokens=%d hit_bytes=%d/%d queue_sum=%s peak_rss_KiB=%d", model, device, name, wall, w.Forwards.Load(), w.Rows.Load(), w.Tokens.Load(), w.HitBytes.Load(), w.InputBytes.Load(), time.Duration(w.QueueNanos.Load()), peakKiB)
			return digests, w.Forwards.Load()
		}
		texts := make([]string, fields)
		for i := range texts {
			texts[i] = historyWords(words, i+1)
		}
		texts[0] = "review code\n" + texts[0]
		history := historyBody(texts)
		set(s, "off", false)
		reference, n := run("uncached", s, history)
		require.Positive(t, n)
		set(s, "shared", false)
		cold, n := run("cold", s, history)
		require.Equal(t, reference, cold)
		require.Positive(t, n)
		for _, item := range []struct {
			name string
			s    *Server
		}{{"replay", s}, {"restart", replica}} {
			got, calls := run(item.name, item.s, history)
			require.Equal(t, reference, got)
			// Direct-mapped shared slots may collide: a miss must rescan.
			if item.s == s {
				require.Zero(t, calls)
			} else {
				require.Less(t, calls, n)
			}
		}
		set(s, "memory", false)
		_, added := run("append", s, historyBody(append(texts, historyWords(appended, 101))))
		require.Positive(t, added)
		require.Less(t, added, n)
		texts[0] = strings.Replace(texts[0], "review code", "review data", 1)
		edited := historyBody(texts)
		got, changed := run("edit", s, edited)
		require.Positive(t, changed)
		require.Less(t, changed, n)
		set(s, "off", false)
		ref, _ := run("edit-uncached", s, edited)
		require.Equal(t, ref, got)
		set(s, "memory", false)
		prompt := historyWords(words, 102)
		concurrent := make([][]byte, 8)
		for i := range concurrent {
			concurrent[i] = historyBody([]string{prompt, historyWords(24, 200+i)})
		}
		run("agents", s, concurrent...)
		brief := make([]string, short)
		for i := range brief {
			brief[i] = historyWords(12, 300+i)
		}
		messages := historyBody(brief)
		set(s, "off", false)
		_, singles := run("short-single", s, messages)
		set(s, "off", true)
		packed, batches := run("short-batched", s, messages)
		require.Positive(t, batches)
		require.Less(t, batches, singles)
		set(s, "memory", true)
		batched, _ := run("short-fill", s, messages)
		require.Equal(t, packed, batched)
		batched, calls := run("short-replay", s, messages)
		require.Zero(t, calls)
		require.Equal(t, packed, batched)
	}
	for name, times := range samples {
		slices.Sort(times)
		t.Logf("%s requests=%d p50=%s p95=%s", name, len(times), times[(len(times)-1)/2], times[(len(times)*95-1)/100])
	}
}

func historyWords(n, seed int) string {
	words := [...]string{" file", " name", " set", " key", " data", " list", " code", " new", " read", " use", " test", " run", " call", " for", " check", " map"}
	r := rand.New(rand.NewPCG(uint64(seed), 43))
	var b strings.Builder
	b.Grow(n * 5)
	for range n {
		_, _ = b.WriteString(words[r.IntN(len(words))])
	}
	return b.String()
}

const historyContact = "My name is Jane Doe. Please review project-nightjar."

func historyBody(fields []string) []byte {
	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	messages := []message{{"system", fields[0]}, {"user", historyContact}}
	for _, text := range fields[1:] {
		messages = append(messages, message{"user", text})
	}
	b, _ := json.Marshal(map[string][]message{"messages": messages})
	return b
}

func historyStream(ctx context.Context, server *Server, body []byte, user int64) ([32]byte, error) {
	var zero [32]byte
	id := &pluginv1.ContentRequestStart{UserId: user, ApiKeyId: 9, GroupId: 13, Protocol: "chat", MaxBodyBytes: maxRequestBytes}
	stream := &echoStream{testProcessStream: testProcessStream{ctx: ctx}}
	stream.requests = append(stream.requests, &pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_Start{Start: id}})
	for chunk := range slices.Chunk(body, pluginv1.ContentMaxChunkBytes) {
		stream.requests = append(stream.requests, &pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_BodyChunk{BodyChunk: chunk}})
	}
	stream.requests = append(stream.requests, &pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_BodyEnd{BodyEnd: true}})
	if err := server.Process(stream); err != nil {
		return zero, err
	}
	if !stream.decision.GetAllowed() || bytes.Contains(stream.prepared.Bytes(), []byte("project-nightjar")) || !bytes.Contains(stream.restored.Bytes(), []byte(historyContact)) {
		return zero, fmt.Errorf("incomplete masking or restoration (decision %d)", stream.decision.GetStatusCode())
	}
	// Include every per-kind count and action, not just visible masks (warn
	// detections and repeated occurrences may leave the same body).
	h := sha256.New()
	_, _ = h.Write(stream.prepared.Bytes())
	if err := json.NewEncoder(h).Encode(stream.decision.Hits); err != nil {
		return zero, err
	}
	h.Sum(zero[:0])
	return zero, nil
}
