package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type contentProcessLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *contentProcessLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *contentProcessLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type contentProcessTestKV struct {
	mu     sync.Mutex
	values map[string][]byte
	failed bool
}

func (s *contentProcessTestKV) Get(_ context.Context, plugin, namespace, key string) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return nil, false, errors.New("store unavailable")
	}
	value, found := s.values[plugin+"/"+namespace+"/"+key]
	return append([]byte(nil), value...), found, nil
}

func (s *contentProcessTestKV) Set(_ context.Context, plugin, namespace, key string, value []byte, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return errors.New("store unavailable")
	}
	s.values[plugin+"/"+namespace+"/"+key] = append([]byte(nil), value...)
	return nil
}

func (s *contentProcessTestKV) Delete(_ context.Context, plugin, namespace, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return errors.New("store unavailable")
	}
	delete(s.values, plugin+"/"+namespace+"/"+key)
	return nil
}

func (s *contentProcessTestKV) List(_ context.Context, plugin, namespace, prefix string, limit int) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return nil, errors.New("store unavailable")
	}
	base := plugin + "/" + namespace + "/"
	var keys []string
	for key := range s.values {
		if strings.HasPrefix(key, base+prefix) {
			keys = append(keys, strings.TrimPrefix(key, base))
		}
	}
	sort.Strings(keys)
	if len(keys) > limit {
		keys = keys[:limit]
	}
	return keys, nil
}

func TestContentPluginRealProcessIntegration(t *testing.T) {
	archive := os.Getenv("SUB2API_TEST_MASK_PLUGIN_PACKAGE")
	if archive == "" {
		t.Skip("SUB2API_TEST_MASK_PLUGIN_PACKAGE is unset")
	}
	file, err := os.Open(archive)
	require.NoError(t, err)
	cfg := testPluginConfig(t.TempDir(), true)
	hostInfo := PluginHostInfo{Version: "v0.2.32", BuildType: "release"}
	installation, err := NewPluginPackageInstaller(cfg, hostInfo).Install(t.Context(), file, nil)
	require.NoError(t, file.Close())
	require.NoError(t, err)
	require.Equal(t, "microdog.privacy-mask", installation.PluginKey)
	require.True(t, installation.Compatibility.Compatible)
	require.Equal(t, PluginCapabilityContentProcessor, installation.Manifest.capabilityID())
	installation.ID = 71
	installation.State = PluginStateEnabled
	installation.Bindings = contentTestInstallation(installation.ID).Bindings
	installation.Bindings[0].Enabled = true
	store := &contentProcessTestKV{values: make(map[string][]byte)}
	// Keep Unix socket paths short even when the test's generated name is long.
	socketDir, err := os.MkdirTemp("", "mask-ipc-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mode := os.Getenv("SUB2API_TEST_MASK_INFERENCE")
	policy := map[string]any{"secrets": true, "personal": false, "words": []string{"x", "integration-secret"}}
	initial := map[string]any{
		"mapping_key":         base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32)),
		"policy":              policy,
		"mapping_ttl_seconds": 86400,
	}
	if mode != "" {
		initial["cache_mode"] = "shared"
		policy["personal"] = true
		initial["inference"] = map[string]any{
			"mode": mode, "models": map[string]float64{"astrlink-guard": 0.8, "privacy-filter": 0.5},
		}
	}
	configJSON, err := json.Marshal(initial)
	require.NoError(t, err)
	var persisted []byte
	start := func() (*PluginManager, *pluginRuntime) {
		t.Helper()
		host := newPluginHostServiceServer(installation.PluginKey, store, nil, newPluginAccountScope())
		runtimeInstallation := *installation
		runtime, err := startPluginRuntime(ctx, &runtimeInstallation, 5*time.Second, socketDir, host)
		require.NoError(t, err)
		t.Cleanup(runtime.kill)
		if persisted == nil {
			persisted, err = runtime.validateAndApplyNormalizedConfig(ctx, configJSON)
		} else {
			err = runtime.validateAndApplyConfig(ctx, persisted)
		}
		require.NoError(t, err)
		installation.ConfigEncrypted = string(persisted)
		runtime.installation.ConfigEncrypted = string(persisted)
		repo := &contentManagerTestRepo{installations: []*PluginInstallation{installation}}
		manager := NewPluginManager(repo, contentTestEncryptor{}, cfg, hostInfo, store)
		manager.runtimes[installation.ID] = runtime
		manager.localInstallations[installation.ID] = installation
		manager.contentRoute.Store(&pluginRoute{pluginID: installation.ID, runtime: runtime, rolloutPercent: 100, capability: PluginCapabilityContentProcessor})
		return manager, runtime
	}
	manager, runtime := start()
	// The candidate is intentionally different from the active policy. A
	// preview must neither publish it nor put its sample in the mapping store.
	draft := map[string]any{"policy": map[string]any{"personal": true, "words": []string{"preview-only"}}, "cache_mode": "shared"}
	if mode != "" {
		draft["inference"] = initial["inference"]
	}
	previewJSON, err := json.Marshal(draft)
	require.NoError(t, err)
	before := installation.ConfigEncrypted
	if mode == "external" {
		_, err = manager.Preview(ctx, installation.ID, previewJSON, "preview-only", false)
		require.Error(t, err)
	}
	preview, err := manager.Preview(ctx, installation.ID, previewJSON, "My name is Jane Doe. preview-only", mode == "external")
	require.NoError(t, err)
	require.False(t, preview.Blocked)
	require.NotContains(t, preview.Text, "preview-only")
	if mode != "" {
		require.NotContains(t, preview.Text, "Jane Doe")
	} else {
		require.Contains(t, preview.Text, "Jane Doe")
	}
	require.Regexp(t, `__D\.[A-Za-z0-9_-]{16}__`, preview.Text)
	require.NotEmpty(t, preview.Hits)
	require.Empty(t, store.values)
	require.Equal(t, before, installation.ConfigEncrypted)
	require.Same(t, runtime, manager.contentRoute.Load().runtime)
	info := contentTestInfo()
	probeDetector := func() {
		t.Helper()
		// The host strips the process environment. Exercise native loading or
		// verified remote trust through the signed plugin's deployment paths.
		probe, prepared, err := manager.StartContentProcessing(ctx, info, []byte(`{"messages":[{"role":"user","content":"My name is Jane Doe."}]}`))
		require.NoError(t, err)
		defer probe.Close()
		require.NotContains(t, string(prepared), "Jane Doe")
		require.Regexp(t, `__D\.[A-Za-z0-9_-]{16}__`, string(prepared))
		require.NoError(t, probe.StartResponse(200, http.Header{"Content-Type": {"application/json"}}))
		var echo bytes.Buffer
		require.NoError(t, probe.WriteResponse(prepared, &echo))
		require.NoError(t, probe.FinishResponse(&echo))
		require.Contains(t, echo.String(), "My name is Jane Doe.")
	}
	if mode != "" {
		probeDetector()
	}
	original := "integration-secret x"
	body := []byte(`{"messages":[{"role":"user","content":"integration-secret x"}]}`)
	session, masked, err := manager.StartContentProcessing(ctx, info, body)
	require.NoError(t, err)
	require.NotNil(t, session)
	defer session.Close()
	assert.NotContains(t, string(masked), "integration-secret")
	// A change affects the next request, never an in-flight response. The
	// already masked request below must still restore text and tool arguments.
	repo, ok := manager.repo.(*contentManagerTestRepo)
	require.True(t, ok)
	repo.excludedGroupID = info.Identity.GroupID
	skipped, originalBody, err := manager.StartContentProcessing(ctx, info, body)
	require.NoError(t, err)
	require.Nil(t, skipped)
	require.Equal(t, body, originalBody)
	var request struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	require.NoError(t, json.Unmarshal(masked, &request))
	var maskedText string
	for _, message := range request.Messages {
		if message.Role == "user" {
			maskedText = message.Content
		}
	}
	require.NotEmpty(t, maskedText)
	assert.NotEqual(t, original, maskedText)
	assert.Greater(t, len(maskedText), len(original))
	assert.NotContains(t, strings.Fields(maskedText), "x")
	require.NoError(t, session.StartResponse(200, http.Header{"Content-Type": {"application/json"}}))
	toolArgs, err := json.Marshal(map[string]string{"value": maskedText})
	require.NoError(t, err)
	responseJSON, err := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{
		"content":    maskedText,
		"tool_calls": []any{map[string]any{"id": "call_test", "type": "function", "function": map[string]any{"name": "lookup", "arguments": string(toolArgs)}}},
	}}}})
	require.NoError(t, err)
	var restored bytes.Buffer
	require.NoError(t, session.WriteResponse(responseJSON, &restored))
	require.NoError(t, session.FinishResponse(&restored))
	var response struct {
		Choices []struct {
			Message struct {
				Content   string `json:"content"`
				ToolCalls []struct {
					Function struct {
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	require.NoError(t, json.Unmarshal(restored.Bytes(), &response))
	require.Len(t, response.Choices, 1)
	assert.Equal(t, original, response.Choices[0].Message.Content)
	require.Len(t, response.Choices[0].Message.ToolCalls, 1)
	var restoredArgs map[string]string
	require.NoError(t, json.Unmarshal([]byte(response.Choices[0].Message.ToolCalls[0].Function.Arguments), &restoredArgs))
	assert.Equal(t, original, restoredArgs["value"])
	assert.Zero(t, runtime.inFlight.Load())
	store.mu.Lock()
	storedValues := make([][]byte, 0, len(store.values))
	for _, value := range store.values {
		storedValues = append(storedValues, append([]byte(nil), value...))
	}
	store.mu.Unlock()
	require.NotEmpty(t, storedValues)
	for _, value := range storedValues {
		assert.NotContains(t, string(value), "integration-secret")
		assert.NotContains(t, string(value), "Jane Doe")
	}
	repo.excludedGroupID = 0
	retained, remasked, err := manager.StartContentProcessing(ctx, info, body)
	require.NoError(t, err)
	require.NotNil(t, retained)
	defer retained.Close()
	require.Equal(t, masked, remasked)
	priorRoute := manager.contentRoute.Load()
	repo.configErr = errors.New("configuration database unavailable")
	_, err = manager.SaveConfig(ctx, installation.ID, configJSON)
	require.Error(t, err)
	assert.Same(t, priorRoute, manager.contentRoute.Load())
	assert.False(t, runtime.draining.Load())
	repo.configErr = nil
	var policyUpdate map[string]any
	require.NoError(t, json.Unmarshal(persisted, &policyUpdate))
	originalMappingKey := policyUpdate["mapping_key"]
	require.NotEmpty(t, originalMappingKey)
	delete(policyUpdate, "mapping_key")
	policyUpdate["mapping_ttl_seconds"] = 43200
	policyUpdateJSON, err := json.Marshal(policyUpdate)
	require.NoError(t, err)
	persisted, err = manager.SaveConfig(ctx, installation.ID, policyUpdateJSON)
	require.NoError(t, err)
	var updatedConfig map[string]any
	require.NoError(t, json.Unmarshal(persisted, &updatedConfig))
	assert.Equal(t, originalMappingKey, updatedConfig["mapping_key"])
	assert.EqualValues(t, 43200, updatedConfig["mapping_ttl_seconds"])
	assert.NotSame(t, priorRoute.runtime, manager.contentRoute.Load().runtime)
	persistedRoute := manager.contentRoute.Load()
	persistedEncrypted := installation.ConfigEncrypted
	updatedConfig["mapping_key"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x43}, 32))
	replacementJSON, err := json.Marshal(updatedConfig)
	require.NoError(t, err)
	_, err = manager.SaveConfig(ctx, installation.ID, replacementJSON)
	require.Error(t, err)
	assert.Same(t, persistedRoute, manager.contentRoute.Load())
	assert.Equal(t, persistedEncrypted, installation.ConfigEncrypted)
	assert.True(t, runtime.draining.Load())
	assert.False(t, runtime.client.Exited())
	require.NoError(t, retained.StartResponse(200, http.Header{"Content-Type": {"application/json"}}))
	restored.Reset()
	require.NoError(t, retained.WriteResponse(responseJSON, &restored))
	require.NoError(t, retained.FinishResponse(&restored))
	assert.Contains(t, restored.String(), "integration-secret")
	runtime = manager.contentRoute.Load().runtime
	t.Cleanup(runtime.kill)
	runtime.kill()
	manager, restarted := start()
	if mode != "" {
		probeDetector()
		health, err := restarted.status(ctx)
		require.NoError(t, err)
		var counters struct {
			Shared int `json:"cache_shared"`
		}
		require.NoError(t, json.Unmarshal([]byte(health.GetStatusJson()), &counters))
		require.Positive(t, counters.Shared, "a fresh plugin must recover the model result through broker KV")
	}
	// The restarted process must load the prior request's mappings from host KV.
	session, _, err = manager.StartContentProcessing(ctx, info, []byte(`{"messages":[{"role":"user","content":"hello"}]}`))
	require.NoError(t, err)
	defer session.Close()
	require.NoError(t, session.StartResponse(200, http.Header{"Content-Type": {"text/event-stream"}}))
	mid := len(maskedText) / 4
	var upstreamSSE bytes.Buffer
	for _, part := range []string{maskedText[:mid], maskedText[mid:]} {
		event, err := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": part}}}})
		require.NoError(t, err)
		_, _ = upstreamSSE.WriteString("data: ")
		_, _ = upstreamSSE.Write(event)
		_, _ = upstreamSSE.WriteString("\n\n")
	}
	_, _ = upstreamSSE.WriteString("data: [DONE]\n\n")
	var restoredSSE bytes.Buffer
	sseBytes := upstreamSSE.Bytes()
	for len(sseBytes) > 0 {
		chunkSize := min(23, len(sseBytes))
		require.NoError(t, session.WriteResponse(sseBytes[:chunkSize], &restoredSSE))
		require.NoError(t, session.FlushResponse(&restoredSSE))
		sseBytes = sseBytes[chunkSize:]
	}
	require.NoError(t, session.FinishResponse(&restoredSSE))
	var restoredText strings.Builder
	for _, line := range strings.Split(restoredSSE.String(), "\n") {
		data, found := strings.CutPrefix(line, "data: ")
		if !found || data == "[DONE]" {
			continue
		}
		var event struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		require.NoError(t, json.Unmarshal([]byte(data), &event))
		for _, choice := range event.Choices {
			_, _ = restoredText.WriteString(choice.Delta.Content)
		}
	}
	assert.Equal(t, original, restoredText.String())
	assert.Zero(t, restarted.inFlight.Load())
	other := info
	other.Identity.UserID++
	session, _, err = manager.StartContentProcessing(ctx, other, []byte(`{"messages":[{"role":"user","content":"hello"}]}`))
	require.NoError(t, err)
	defer session.Close()
	require.NoError(t, session.StartResponse(200, http.Header{"Content-Type": {"application/json"}}))
	responseJSON, err = json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": maskedText}}}})
	require.NoError(t, err)
	restored.Reset()
	require.NoError(t, session.WriteResponse(responseJSON, &restored))
	require.NoError(t, session.FinishResponse(&restored))
	assert.NotContains(t, restored.String(), "integration-secret")
	store.mu.Lock()
	store.failed = true
	store.mu.Unlock()
	logBuffer := &contentProcessLogBuffer{}
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logBuffer, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	session, allowedBody, err := manager.StartContentProcessing(ctx, info, body)
	require.Error(t, err)
	assert.Nil(t, session)
	assert.Nil(t, allowedBody)
	assert.Zero(t, restarted.inFlight.Load())
	// The real plugin process must report a content-free failure reason through
	// its stderr, forwarded by the host logger.
	require.Eventually(t, func() bool {
		logs := logBuffer.String()
		return strings.Contains(logs, "plugin_log") &&
			strings.Contains(logs, "privacy_request_denied") &&
			strings.Contains(logs, "storage_unavailable")
	}, 3*time.Second, 20*time.Millisecond, "logs: %s", logBuffer.String())
	assert.NotContains(t, logBuffer.String(), "integration-secret")
}
