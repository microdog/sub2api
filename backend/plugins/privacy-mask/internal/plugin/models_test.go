package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/detectors"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
	"github.com/stretchr/testify/require"
)

const fixtureToken = "test-inference-service-credential-0123456789"

func useFixtureEndpoint(t *testing.T, fixture http.Handler) {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/detect" || r.Header.Get("Authorization") != "Bearer "+fixtureToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("X-Privacy-Generation", inference.Generation("cpu"))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		fixture.ServeHTTP(w, r)
	})
	useInferenceEndpoint(t, handler)
}

func useInferenceEndpoint(t *testing.T, handler http.Handler) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	previous := remoteRoot
	remoteRoot = t.TempDir()
	t.Cleanup(func() { remoteRoot = previous })
	require.NoError(t, os.WriteFile(filepath.Join(remoteRoot, "endpoint"), []byte(server.URL+"\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(remoteRoot, "token"), []byte(fixtureToken+"\n"), 0600))
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	require.NoError(t, os.WriteFile(filepath.Join(remoteRoot, "ca.pem"), cert, 0600))
}

func modelServer(t *testing.T, mode, policy string, names ...string) *Server {
	t.Helper()
	server := New()
	server.host = newMemoryHost()
	scores := map[string]float64{inference.Guard: 0.8, inference.Filter: 0.5}
	if len(names) == 1 {
		scores = map[string]float64{names[0]: scores[names[0]]}
	}
	options, err := json.Marshal(modelConfig{Mode: mode, Models: scores})
	require.NoError(t, err)
	raw := `{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mapping_ttl_seconds":86400,"policy":` + policy + `,"inference":` + string(options) + `}`
	applied, err := server.ApplyConfig(t.Context(), &pluginv1.ApplyConfigRequest{ConfigJson: []byte(raw)})
	require.NoError(t, err)
	require.True(t, applied.Applied, applied.Message)
	t.Cleanup(server.config.Load().models.cancel)
	return server
}

// Reflect only the prepared upstream text back as the completion. A denied
// request never gets a response stream and must not have sent any body chunks.
type echoStream struct {
	testProcessStream
	prepared, restored bytes.Buffer
	decision           *pluginv1.ContentDecision
}

func (s *echoStream) Send(response *pluginv1.ContentProcessResponse) error {
	_, _ = s.prepared.Write(response.GetPreparedBodyChunk())
	_, _ = s.restored.Write(response.GetResponseChunk())
	if d := response.GetDecision(); d != nil {
		s.decision = d
		if d.Allowed {
			var input struct {
				Messages []struct {
					Role    string
					Content string
				}
			}
			if err := json.Unmarshal(s.prepared.Bytes(), &input); err != nil {
				return err
			}
			var text string
			found := false
			for _, message := range input.Messages {
				if message.Role == "user" {
					text, found = message.Content, true
					break
				}
			}
			if !found {
				return errors.New("prepared request has no user message")
			}
			encoded, err := json.Marshal(text)
			if err != nil {
				return err
			}
			body := []byte(`{"choices":[{"message":{"content":` + string(encoded) + `}}]}`)
			s.requests = append(s.requests,
				&pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_ResponseStart{ResponseStart: &pluginv1.ContentResponseStart{StatusCode: 200, Headers: map[string]*pluginv1.HeaderValues{"Content-Type": {Values: []string{"application/json"}}}}}},
				&pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_ResponseChunk{ResponseChunk: body}},
				&pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_ResponseEnd{ResponseEnd: true}},
			)
		}
	}
	return nil
}

func processText(t *testing.T, server *Server, text string) *echoStream {
	t.Helper()
	body, err := json.Marshal(map[string]any{"messages": []map[string]string{{"role": "user", "content": text}}})
	require.NoError(t, err)
	identity := &pluginv1.ContentRequestStart{UserId: 42, ApiKeyId: 13, GroupId: 11, Protocol: "chat", MaxBodyBytes: 1 << 20}
	stream := &echoStream{testProcessStream: testProcessStream{ctx: t.Context(), requests: []*pluginv1.ContentProcessRequest{
		{Frame: &pluginv1.ContentProcessRequest_Start{Start: identity}},
		{Frame: &pluginv1.ContentProcessRequest_BodyChunk{BodyChunk: body}},
		{Frame: &pluginv1.ContentProcessRequest_BodyEnd{BodyEnd: true}},
	}}}
	require.NoError(t, server.Process(stream))
	require.NotNil(t, stream.decision)
	if !stream.decision.Allowed {
		require.Zero(t, stream.prepared.Len())
		host, ok := server.host.(*memoryHost)
		require.True(t, ok)
		require.Empty(t, host.values)
	} else {
		var output struct {
			Choices []struct{ Message struct{ Content string } }
		}
		require.NoError(t, json.Unmarshal(stream.restored.Bytes(), &output))
		require.Equal(t, text, output.Choices[0].Message.Content)
	}
	return stream
}

func TestServiceThresholdsAndActionsRemainLocal(t *testing.T) {
	const original = "Jane Doe, Aiko, hidden-word, 2024-01-01"
	useFixtureEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req inference.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Texts) != 1 || req.Texts[0] != strings.ReplaceAll(original, "hidden-word", strings.Repeat(" ", len("hidden-word"))) {
			t.Error("detectors received an unexpected or unprotected field")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"model":"astrlink-guard","spans":[[{"start":0,"end":8,"label":"private_person","score":0.8},{"start":10,"end":14,"label":"private_person","score":0.79}]]},{"model":"privacy-filter","spans":[[{"start":0,"end":8,"label":"private_person","score":0.99},{"start":29,"end":39,"label":"private_date","score":0.51}]]}]}`))
	}))
	for _, action := range []string{"warn", "block", "mask"} {
		server := modelServer(t, "external", `{"personal":true,"words":["hidden-word"],"actions":{"date":"`+action+`"}}`)
		stream := processText(t, server, original)
		if action == "block" {
			require.EqualValues(t, 400, stream.decision.StatusCode)
			continue
		}
		require.True(t, stream.decision.Allowed)
		body := stream.prepared.String()
		require.NotContains(t, body, "Jane Doe")
		require.NotContains(t, body, "hidden-word")
		require.Contains(t, body, "Aiko")
		require.Equal(t, action == "warn", strings.Contains(body, "2024-01-01"))
		var people int64
		for _, hit := range stream.decision.Hits {
			if hit.Kind == "person" {
				people += hit.Count
			}
		}
		require.EqualValues(t, 1, people, "overlapping model detections were counted twice")
	}
}

func TestUnavailableModelHoldsBackRequestAndPolicyCanBeRepaired(t *testing.T) {
	useFixtureEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"model":"astrlink-guard","spans":[[]]}]}`)) // second model missing
	}))
	priorRoot := assetRoot
	assetRoot = t.TempDir()
	t.Cleanup(func() { assetRoot = priorRoot })
	modes := []string{"external"}
	if detectors.NativeSupported {
		modes = append(modes, "internal")
	}
	for _, mode := range modes {
		s := modelServer(t, mode, `{"personal":true,"words":["internal-value"]}`)
		denied := processText(t, s, "Jane Doe, internal-value")
		require.EqualValues(t, 503, denied.decision.StatusCode)
		require.NotContains(t, denied.decision.Message+s.status(), "Jane Doe")
		previous := s.config.Load().config
		previous.Inference = nil
		raw, err := json.Marshal(previous)
		require.NoError(t, err)
		result, err := s.ApplyConfig(context.Background(), &pluginv1.ApplyConfigRequest{ConfigJson: raw})
		require.NoError(t, err)
		require.True(t, result.Applied)
		allowed := processText(t, s, "Jane Doe, internal-value")
		require.True(t, allowed.decision.Allowed)
		require.NotContains(t, allowed.prepared.String(), "internal-value")
	}
}

func TestPortableBuildRejectsInternalConfigWithoutReplacingSavedConfig(t *testing.T) {
	if detectors.NativeSupported {
		t.Skip("internal inference is available in this build")
	}

	server := New()
	server.host = newMemoryHost()
	prior := []byte(`{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mapping_ttl_seconds":86400,"policy":{"personal":true}}`)
	applied, err := server.ApplyConfig(t.Context(), &pluginv1.ApplyConfigRequest{ConfigJson: prior})
	require.NoError(t, err)
	require.True(t, applied.Applied)

	internal := []byte(`{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mapping_ttl_seconds":86400,"policy":{"personal":true},"inference":{"mode":"internal","models":{"astrlink-guard":0.8}}}`)
	validated, err := server.ValidateConfig(t.Context(), &pluginv1.ValidateConfigRequest{ConfigJson: internal})
	require.NoError(t, err)
	require.False(t, validated.Valid)
	require.Contains(t, validated.Message, "external-only build")

	applied, err = server.ApplyConfig(t.Context(), &pluginv1.ApplyConfigRequest{ConfigJson: internal})
	require.NoError(t, err)
	require.False(t, applied.Applied)
	require.Contains(t, applied.Message, "external-only build")

	tested, err := server.TestConfig(t.Context(), &pluginv1.TestConfigRequest{ConfigJson: internal})
	require.NoError(t, err)
	require.False(t, tested.Success)
	require.Contains(t, tested.Message, "external-only build")

	// Rejection must leave the previous rules-only policy serving traffic.
	stream := processText(t, server, "contact user@example.org")
	require.True(t, stream.decision.Allowed)
	require.NotContains(t, stream.prepared.String(), "user@example.org")
}

func TestIncompleteLaterBatchRejectsAllDetections(t *testing.T) {
	sizes := make(chan int, 2)
	useFixtureEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req inference.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		sizes <- len(req.Texts)
		w.Header().Set("Content-Type", "application/json")
		if len(req.Texts) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		spans := make([][]inference.Span, len(req.Texts))
		for i := range spans {
			spans[i] = []inference.Span{{Start: 0, End: 4, Label: "private_person", Score: 1}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []inference.Result{{Model: inference.Guard, Spans: spans}}})
	}))
	s := modelServer(t, "external", `{"personal":true}`, inference.Guard)
	texts := make([]string, inference.MaxTexts+1)
	for i := range texts {
		texts[i] = "Jane " + strconv.Itoa(i)
	}
	detections, err := s.config.Load().detect(t.Context(), texts, nil)
	require.Error(t, err)
	require.Nil(t, detections)
	require.Len(t, sizes, 2)
	require.Equal(t, inference.MaxTexts, <-sizes)
	require.Equal(t, 1, <-sizes)
}

func requireDetectFailure(t *testing.T, err error, reason string) *detectError {
	t.Helper()
	require.Error(t, err)
	require.ErrorIs(t, err, masking.ErrDetection)
	var typed *detectError
	require.ErrorAs(t, err, &typed)
	require.Equal(t, reason, typed.reason)
	return typed
}

func TestDetectFailureReasons(t *testing.T) {
	model := &modelConfig{Mode: "external", Models: map[string]float64{inference.Guard: 0.8}, TimeoutMS: 2000}
	t.Run("model_session_missing", func(t *testing.T) {
		c := &settings{config: Config{Inference: model}}
		_, err := c.detect(t.Context(), []string{"Jane"}, nil)
		_ = requireDetectFailure(t, err, "model_session_missing")
	})
	t.Run("model_session_closed", func(t *testing.T) {
		c := &settings{config: Config{Inference: model}, models: newSession(model)}
		c.models.cancel()
		_, err := c.detect(t.Context(), []string{"Jane"}, nil)
		_ = requireDetectFailure(t, err, "model_session_closed")
	})
	t.Run("model_load_failed", func(t *testing.T) {
		session := newSession(model)
		session.loadErr = errors.New("weights missing")
		session.start.Do(func() {})
		close(session.ready)
		t.Cleanup(session.cancel)
		c := &settings{config: Config{Inference: model}, models: session}
		_, err := c.detect(t.Context(), []string{"Jane"}, nil)
		typed := requireDetectFailure(t, err, "model_load_failed")
		require.ErrorContains(t, typed.cause, "weights missing")
	})
	t.Run("generation_check_failed", func(t *testing.T) {
		c, b := cacheSettings(t, "memory")
		b.headError.Store(true)
		_, err := c.detect(t.Context(), []string{"Jane"}, nil)
		typed := requireDetectFailure(t, err, "generation_check_failed")
		require.ErrorContains(t, typed.cause, "offline")
	})
	t.Run("generation_invalid", func(t *testing.T) {
		c, b := cacheSettings(t, "memory")
		invalid := "not-a-digest"
		b.generation.Store(&invalid)
		_, err := c.detect(t.Context(), []string{"Jane"}, nil)
		_ = requireDetectFailure(t, err, "generation_invalid")
	})
	t.Run("invalid_text", func(t *testing.T) {
		c, _ := cacheSettings(t, "memory")
		_, err := c.detect(t.Context(), []string{""}, nil)
		_ = requireDetectFailure(t, err, "invalid_text")
	})
	t.Run("predict_failed", func(t *testing.T) {
		c, b := cacheSettings(t, "memory")
		b.scan = func(context.Context, inference.Request) ([]inference.Result, error) {
			return nil, errors.New("transport exploded")
		}
		_, err := c.detect(t.Context(), []string{"Jane"}, nil)
		typed := requireDetectFailure(t, err, "predict_failed")
		require.ErrorContains(t, typed.cause, "transport exploded")
	})
}

func TestProcessLogsInferenceFailure(t *testing.T) {
	useFixtureEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	s := modelServer(t, "external", `{"personal":true}`, inference.Guard)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	stream := processText(t, s, "Jane Doe")
	require.EqualValues(t, 503, stream.decision.StatusCode)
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
	require.Equal(t, "request", event["source"])
	require.Contains(t, event["detail"], "status 503")
	require.NotContains(t, logs.String(), "Jane Doe")
	require.NotContains(t, logs.String(), fixtureToken)
}

func TestModelConfigurationRejectsUnsafeOptions(t *testing.T) {
	for _, settings := range []string{
		`{"mode":"unknown","models":{"astrlink-guard":0.8}}`,
		`{"mode":"internal","models":{}}`,
		`{"mode":"internal","models":{"privacy-filter":-1}}`,
		`{"mode":"external","models":{"astrlink-guard":null}}`,
		`{"mode":"external","models":{"astrlink-guard":0.8},"endpoint":"https://user-controlled.invalid"}`,
		`{"mode":"internal","models":{"privacy-filter":0.5},"root":"/tmp/untrusted"}`,
	} {
		_, err := parseConfig([]byte(`{"inference":`+settings+`}`), nil, true)
		require.Error(t, err)
	}
}
