package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPreviewIsolatedFromLivePolicyAndStorage(t *testing.T) {
	server := New()
	live := fixtureConfig(t, `{"policy":{"words":["live"]}}`)
	server.config.Store(live)
	before := server.status()
	// Deliberately no host: preview must not read or write mappings or shared detections.
	draft := []byte(`{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","cache_mode":"shared","placeholder_tag":"PREVIEW","policy":{"personal":true,"kinds":{"phone":false},"words":["draft"],"actions":{"email":"warn"}}}`)
	req := &pluginv1.ContentPreviewRequest{Text: "live draft user@example.org 13800138000", ConfigJson: draft}
	first, err := server.Preview(t.Context(), req)
	require.NoError(t, err)
	require.Regexp(t, `^live __PREVIEW\.[A-Za-z0-9_-]{16}__ user@example.org 13800138000$`, first.Text)
	require.Len(t, first.Hits, 2)
	require.Equal(t, "email", first.Hits[0].Kind)
	require.Equal(t, "warn", first.Hits[0].Action)
	require.EqualValues(t, 1, first.Hits[0].Count)
	second, err := server.Preview(t.Context(), req)
	require.NoError(t, err)
	require.NotEqual(t, first.Text, second.Text, "two previews shared a stable masking identity")
	req.ConfigJson = []byte(`{"policy":{"personal":true,"actions":{"email":"block"}}}`)
	blocked, err := server.Preview(t.Context(), req)
	require.NoError(t, err)
	require.True(t, blocked.Blocked)
	require.Empty(t, blocked.Text)
	require.Equal(t, "block", blocked.Hits[0].Action)
	require.Same(t, live, server.config.Load())
	require.Equal(t, before, server.status())
}

func TestPreviewRejectsInvalidDraftAndUnboundedOutput(t *testing.T) {
	server := New()
	for _, tc := range []struct {
		config, text string
		code         codes.Code
	}{
		{`{}`, "", codes.InvalidArgument},
		{`{}`, strings.Repeat("界", 5500), codes.InvalidArgument},
		{`{"policy":{"thresholds":{"person":0}}}`, "sample", codes.InvalidArgument},
		{`{"policy":{"secrets":true,"kinds":{"named_secret":false}},"inference":{"mode":"external","models":{"astrlink-guard":0.8}}}`, "sample", codes.InvalidArgument},
		{`{"policy":{"secrets":false,"infrastructure":true,"kinds":{"url":false}},"inference":{"mode":"external","models":{"privacy-filter":0.5}}}`, "sample", codes.InvalidArgument},
		{`{"policy":{"thresholds":{"word":0.5}}}`, "sample", codes.InvalidArgument},
		{`{"policy":{"thresholds":{"url":1.1}}}`, "sample", codes.InvalidArgument},
		{`{"policy":{"rules":[{"kind":"test","pattern":"private-value("}]}}`, "sample", codes.InvalidArgument},
		{`{"policy":{"words":["x"]}}`, strings.Repeat("x", 12000), codes.ResourceExhausted},
	} {
		result, err := server.Preview(t.Context(), &pluginv1.ContentPreviewRequest{Text: tc.text, ConfigJson: []byte(tc.config)})
		require.Nil(t, result)
		require.Equal(t, tc.code, status.Code(err))
		require.NotContains(t, err.Error(), "private-value")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := server.Preview(ctx, &pluginv1.ContentPreviewRequest{ConfigJson: []byte(`{}`), Text: "sample"})
	require.Equal(t, codes.Canceled, status.Code(err))
}

func TestPreviewLogsInferenceFailure(t *testing.T) {
	useFixtureEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	s := New()
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	_, err := s.Preview(t.Context(), &pluginv1.ContentPreviewRequest{
		Text:          "Jane Doe",
		AllowExternal: true,
		ConfigJson:    []byte(`{"policy":{"personal":true},"inference":{"mode":"external","models":{"astrlink-guard":0.8}}}`),
	})
	require.Equal(t, codes.Unavailable, status.Code(err))
	var event map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var candidate map[string]any
		if json.Unmarshal([]byte(line), &candidate) != nil || candidate["msg"] != "privacy_inference_failed" {
			continue
		}
		event = candidate
	}
	require.NotNil(t, event, "missing privacy_inference_failed log")
	require.Equal(t, "predict_failed", event["reason"])
	require.Equal(t, "preview", event["source"])
	require.Contains(t, event["detail"], "status 503")
	require.NotContains(t, logs.String(), "Jane Doe")
}

func TestPreviewExternalConsentAndNoReuse(t *testing.T) {
	var calls atomic.Int32
	useFixtureEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req inference.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Partition != "" || len(req.Texts) != 1 || req.Texts[0] != "Aiko        " {
			t.Error("preview leaked the rule-masked value or reused a partition")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"model":"astrlink-guard","spans":[[{"start":0,"end":4,"label":"private_person","score":0.7}]]}]}`))
	}))
	s := New()
	req := &pluginv1.ContentPreviewRequest{Text: "Aiko private", ConfigJson: []byte(`{"policy":{"personal":true,"words":["private"],"thresholds":{"person":0.7}},"inference":{"mode":"external","models":{"astrlink-guard":0.9}},"cache_mode":"shared"}`)}
	_, err := s.Preview(t.Context(), req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Zero(t, calls.Load())
	req.AllowExternal = true
	for range 2 {
		response, err := s.Preview(t.Context(), req)
		require.NoError(t, err)
		require.NotContains(t, response.Text, "Aiko")
		require.NotContains(t, response.Text, "private")
		require.Len(t, response.Hits, 2)
	}
	require.EqualValues(t, 2, calls.Load())
	require.Nil(t, s.config.Load())
}

func TestPolicyChangesFilterCachedModelResults(t *testing.T) {
	var calls atomic.Int32
	useFixtureEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"model":"astrlink-guard","spans":[[{"start":0,"end":4,"label":"private_person","score":0.7},{"start":5,"end":13,"label":"ip_address","score":0.98}]]}]}`))
	}))
	s := modelServer(t, "external", `{"personal":true}`, inference.Guard)
	text := "Aiko 10.0.0.1"
	first := processText(t, s, text)
	require.Contains(t, first.prepared.String(), "Aiko")
	require.NotContains(t, first.prepared.String(), "10.0.0.1")
	apply := func(policy string) string {
		t.Helper()
		cfg := s.config.Load().config
		raw, err := json.Marshal(map[string]any{"mapping_key": cfg.MappingKey, "inference": cfg.Inference, "policy": json.RawMessage(policy)})
		require.NoError(t, err)
		reply, err := s.ApplyConfig(t.Context(), &pluginv1.ApplyConfigRequest{ConfigJson: raw})
		require.NoError(t, err)
		require.True(t, reply.Applied, reply.Message)
		return processText(t, s, text).prepared.String()
	}
	second := apply(`{"personal":true,"infrastructure":false,"thresholds":{"person":0.7}}`)
	require.NotContains(t, second, "Aiko")
	require.Contains(t, second, "10.0.0.1")
	third := apply(`{"personal":true,"kinds":{"person":false,"ip_address":false},"thresholds":{"person":0.5}}`)
	require.Contains(t, third, text)
	fourth := apply(`{"secrets":false,"personal":false,"infrastructure":true}`)
	require.Contains(t, fourth, "Aiko")
	require.NotContains(t, fourth, "10.0.0.1")
	require.EqualValues(t, 1, calls.Load(), "current policy must re-filter the same cached raw predictions")
}
