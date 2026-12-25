package plugin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type memoryHost struct {
	mu     sync.Mutex
	values map[string][]byte
	ttls   map[string]int64
	fail   bool
}

func newMemoryHost() *memoryHost {
	return &memoryHost{values: make(map[string][]byte), ttls: make(map[string]int64)}
}
func (h *memoryHost) storageKey(namespace, key string) string { return namespace + "/" + key }
func (h *memoryHost) KVGet(_ context.Context, request *pluginv1.KVGetRequest, _ ...grpc.CallOption) (*pluginv1.KVGetResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fail {
		return nil, errors.New("unavailable")
	}
	value, found := h.values[h.storageKey(request.Namespace, request.Key)]
	return &pluginv1.KVGetResponse{Found: found, Value: append([]byte(nil), value...)}, nil
}
func (h *memoryHost) KVSet(_ context.Context, request *pluginv1.KVSetRequest, _ ...grpc.CallOption) (*pluginv1.KVSetResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fail {
		return nil, errors.New("unavailable")
	}
	key := h.storageKey(request.Namespace, request.Key)
	h.values[key] = append([]byte(nil), request.Value...)
	h.ttls[key] = request.TtlSeconds
	return &pluginv1.KVSetResponse{}, nil
}
func (h *memoryHost) KVDelete(_ context.Context, request *pluginv1.KVDeleteRequest, _ ...grpc.CallOption) (*pluginv1.KVDeleteResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fail {
		return nil, errors.New("unavailable")
	}
	key := h.storageKey(request.Namespace, request.Key)
	delete(h.values, key)
	delete(h.ttls, key)
	return &pluginv1.KVDeleteResponse{}, nil
}
func (*memoryHost) KVList(context.Context, *pluginv1.KVListRequest, ...grpc.CallOption) (*pluginv1.KVListResponse, error) {
	return &pluginv1.KVListResponse{}, nil
}
func (*memoryHost) ListAccounts(context.Context, *pluginv1.ListAccountsRequest, ...grpc.CallOption) (*pluginv1.ListAccountsResponse, error) {
	return &pluginv1.ListAccountsResponse{}, nil
}
func (*memoryHost) ResolveOutboundIdentity(context.Context, *pluginv1.ResolveOutboundIdentityRequest, ...grpc.CallOption) (*pluginv1.ResolveOutboundIdentityResponse, error) {
	return &pluginv1.ResolveOutboundIdentityResponse{}, nil
}

func fixtureConfig(t *testing.T, input string) *settings {
	t.Helper()
	response, err := New().ValidateConfig(context.Background(), &pluginv1.ValidateConfigRequest{ConfigJson: []byte(input)})
	if err != nil || !response.Valid {
		t.Fatalf("validate config: %v %s", err, response.Message)
	}
	config, err := parseConfig(response.NormalizedConfigJson, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func TestConfigCreatesStableKeyAndPreservesIt(t *testing.T) {
	server := New()
	first, err := server.ValidateConfig(context.Background(), &pluginv1.ValidateConfigRequest{ConfigJson: []byte(`{"policy":{"secrets":true},"mapping_ttl_seconds":86400}`)})
	if err != nil || !first.Valid {
		t.Fatalf("first validation: %v %s", err, first.Message)
	}
	created, err := parseConfig(first.NormalizedConfigJson, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(created.config.MappingKey)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("generated key is not 32 bytes: %v", err)
	}
	if response, _ := server.ApplyConfig(context.Background(), &pluginv1.ApplyConfigRequest{ConfigJson: first.NormalizedConfigJson}); !response.Applied {
		t.Fatal(response.Message)
	}
	updated, err := server.ValidateConfig(context.Background(), &pluginv1.ValidateConfigRequest{ConfigJson: []byte(`{"policy":{"personal":true},"mapping_ttl_seconds":86400}`)})
	if err != nil || !updated.Valid {
		t.Fatalf("updated validation: %v %s", err, updated.Message)
	}
	var normalized Config
	if err := json.Unmarshal(updated.NormalizedConfigJson, &normalized); err != nil {
		t.Fatal(err)
	}
	if normalized.MappingKey != created.config.MappingKey {
		t.Fatal("policy update rotated the stable mapping key")
	}
	if response, _ := server.ValidateConfig(t.Context(), &pluginv1.ValidateConfigRequest{ConfigJson: []byte(`{"cache_mode":"public","policy":{"secrets":true},"mapping_ttl_seconds":86400}`)}); response.Valid {
		t.Fatal("accepted an unknown detection cache scope")
	}
	badKey := `{"mapping_key":"` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `","mapping_ttl_seconds":86400}`
	if response, _ := server.ValidateConfig(context.Background(), &pluginv1.ValidateConfigRequest{ConfigJson: []byte(badKey)}); response.Valid {
		t.Fatal("key replacement was accepted")
	}
	if response, _ := server.ApplyConfig(context.Background(), &pluginv1.ApplyConfigRequest{ConfigJson: []byte(`{"policy":{"secrets":true},"mapping_ttl_seconds":86400}`)}); response.Applied {
		t.Fatal("ApplyConfig accepted an absent key without a prior save")
	}
}

func TestConfigValidatesPolicyKindReferences(t *testing.T) {
	for _, test := range []struct {
		name, policy string
		valid        bool
	}{
		{"unknown switch", `{"personal":true,"kinds":{"emial":true}}`, false},
		{"unknown action", `{"personal":true,"actions":{"emial":"block"}}`, false},
		{"unknown exception", `{"personal":true,"exceptions":[{"kind":"emial","value":"ops@example.org"}]}`, false},
		{"builtin kinds", `{"personal":true,"kinds":{"email":false},"actions":{"email":"block","person":"warn"}}`, true},
		{"disabled custom kind", `{"custom":false,"rules":[{"kind":"Ticket","prefix":"TKT-"}],"kinds":{"ticket":false},"actions":{"TICKET":"block"},"exceptions":[{"kind":"Ticket","value":"TKT-123"}]}`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := New()
			raw := []byte(`{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","policy":` + test.policy + `}`)
			validated, err := server.ValidateConfig(t.Context(), &pluginv1.ValidateConfigRequest{ConfigJson: raw})
			if err != nil {
				t.Fatal(err)
			}
			if validated.Valid != test.valid {
				t.Fatalf("ValidateConfig valid = %v, want %v: %s", validated.Valid, test.valid, validated.Message)
			}
			if validated.Valid {
				raw = validated.NormalizedConfigJson
			}
			applied, err := server.ApplyConfig(t.Context(), &pluginv1.ApplyConfigRequest{ConfigJson: raw})
			if err != nil {
				t.Fatal(err)
			}
			if applied.Applied != test.valid {
				t.Fatalf("ApplyConfig applied = %v, want %v: %s", applied.Applied, test.valid, applied.Message)
			}
		})
	}
}

func TestMappingStoreEncryptsScopesAndRejectsFailures(t *testing.T) {
	config := fixtureConfig(t, `{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","policy":{"secrets":true},"mapping_ttl_seconds":86400}`)
	identity := &pluginv1.ContentRequestStart{UserId: 3, ApiKeyId: 7, GroupId: 11}
	host := newMemoryHost()
	store, _, err := newMappingStore(context.Background(), host, config, identity)
	if err != nil {
		t.Fatal(err)
	}
	placeholder := "__S2API_MASK_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef__"
	if err := store.persist(map[string]string{placeholder: "integration-secret-value"}); err != nil {
		t.Fatal(err)
	}
	value, err := store.resolve(placeholder)
	if err != nil || value != "integration-secret-value" {
		t.Fatalf("resolve = %q, %v", value, err)
	}
	replica, _, err := newMappingStore(context.Background(), host, config, identity)
	if err != nil {
		t.Fatal(err)
	}
	value, err = replica.resolve(placeholder)
	if err != nil || value != "integration-secret-value" {
		t.Fatalf("cross-replica resolve = %q, %v", value, err)
	}
	other, _, err := newMappingStore(context.Background(), host, config, &pluginv1.ContentRequestStart{UserId: 3, ApiKeyId: 8, GroupId: 11})
	if err != nil {
		t.Fatal(err)
	}
	value, err = other.resolve(placeholder)
	if err != nil || value != "" {
		t.Fatalf("cross-tenant resolve = %q, %v", value, err)
	}
	if _, err := store.resolve("untrusted-key"); err == nil {
		t.Fatal("invalid placeholder accepted as storage key")
	}
	host.mu.Lock()
	for _, encrypted := range host.values {
		if string(encrypted) == "integration-secret-value" {
			host.mu.Unlock()
			t.Fatal("mapping value persisted in plaintext")
		}
	}
	host.mu.Unlock()
	host.mu.Lock()
	host.fail = true
	host.mu.Unlock()
	// placeholder was resolved above, so re-persisting it is intentionally
	// skipped to preserve its retention period; use a fresh mapping here.
	fresh := "__D.0123456789abcdef__"
	if err := store.persist(map[string]string{fresh: "another-secret-value"}); err == nil {
		t.Fatal("storage failure was ignored")
	}
	if _, err := store.resolve(placeholder); err == nil {
		t.Fatal("storage read failure was ignored")
	}
}

func TestMappingStoreConcurrentEntriesAndTTL(t *testing.T) {
	config := fixtureConfig(t, `{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","policy":{"secrets":true},"mapping_ttl_seconds":900}`)
	client := newMemoryHost()
	store, _, err := newMappingStore(context.Background(), client, config, &pluginv1.ContentRequestStart{UserId: 1, ApiKeyId: 2, GroupId: 3})
	if err != nil {
		t.Fatal(err)
	}
	const count = 64
	var group sync.WaitGroup
	for i := range count {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			digest := sha256.Sum256([]byte(strconv.Itoa(i)))
			placeholder := "__S2API_MASK_" + hex.EncodeToString(digest[:]) + "__"
			if err := store.persist(map[string]string{placeholder: "value-" + strconv.Itoa(i)}); err != nil {
				t.Errorf("persist %d: %v", i, err)
			}
		}(i)
	}
	group.Wait()
	client.mu.Lock()
	if len(client.values) != count {
		client.mu.Unlock()
		t.Fatalf("stored %d entries, want %d", len(client.values), count)
	}
	for _, ttl := range client.ttls {
		if ttl != 900 {
			client.mu.Unlock()
			t.Fatalf("stored TTL %d, want 900", ttl)
		}
	}
	client.mu.Unlock()
}

func TestProcessMasksPersistsBeforeAllowedAndRestoresResponse(t *testing.T) {
	config, err := parseConfig([]byte(`{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mapping_ttl_seconds":86400,"policy":{"personal":true},"placeholder_tag":"TEAM_MASK-PII","inject_placeholder_note":true,"placeholder_note":"Keep tokens exactly."}`), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	identity := &pluginv1.ContentRequestStart{UserId: 5, ApiKeyId: 9, GroupId: 13, Protocol: "chat", Path: "/v1/chat/completions", MaxBodyBytes: 1 << 20}
	requestBody := []byte(`{"messages":[{"role":"user","content":"contact customer@example.com"}]}`)
	engine, err := masking.NewEngineWithPlaceholderTag(deriveKey(config.key, "placeholder", identity), nil, config.config.placeholderTag())
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.SetPlaceholderNote(config.note); err != nil {
		t.Fatal(err)
	}
	prepared, err := engine.MaskJSON(requestBody, "chat", config.config.Policy)
	if err != nil {
		t.Fatal(err)
	}
	mappings := engine.Mappings()
	if len(mappings) != 1 {
		t.Fatalf("prepared %d mappings, want one", len(mappings))
	}
	var placeholder string
	for placeholder = range mappings {
	}
	if bytes.Contains(prepared.Body, []byte("customer@example.com")) {
		t.Fatal("request was not masked")
	}
	if !bytes.Contains(prepared.Body, []byte("Keep tokens exactly.")) || !bytes.Contains(prepared.Body, []byte("__TEAM_MASK-PII.")) {
		t.Fatalf("configured note or placeholder tag missing: %s", prepared.Body)
	}
	responseBody := []byte(`{"choices":[{"message":{"content":"Use ` + placeholder + ` only here"}}]}`)
	frames := []*pluginv1.ContentProcessRequest{
		{Frame: &pluginv1.ContentProcessRequest_Start{Start: identity}},
		{Frame: &pluginv1.ContentProcessRequest_BodyChunk{BodyChunk: requestBody}},
		{Frame: &pluginv1.ContentProcessRequest_BodyEnd{BodyEnd: true}},
		{Frame: &pluginv1.ContentProcessRequest_ResponseStart{ResponseStart: &pluginv1.ContentResponseStart{StatusCode: 200, Headers: map[string]*pluginv1.HeaderValues{"Content-Type": {Values: []string{"application/json"}}}}}},
		{Frame: &pluginv1.ContentProcessRequest_ResponseChunk{ResponseChunk: responseBody}},
		{Frame: &pluginv1.ContentProcessRequest_ResponseEnd{ResponseEnd: true}},
	}
	host := newMemoryHost()
	server := New()
	server.config.Store(config)
	server.host = host
	stream := &testProcessStream{ctx: context.Background(), requests: frames}
	if err := server.Process(stream); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if len(stream.responses) < 5 {
		t.Fatalf("got %d process responses", len(stream.responses))
	}
	decisionIndex := -1
	for index, response := range stream.responses {
		if decision := response.GetDecision(); decision != nil {
			decisionIndex = index
			if !decision.Allowed {
				t.Fatalf("request denied: %s", decision.Message)
			}
		}
	}
	if decisionIndex < 1 {
		t.Fatal("allowed decision did not follow prepared body chunks")
	}
	preparedSeen, responseRestored := false, false
	for _, response := range stream.responses {
		if chunk := response.GetPreparedBodyChunk(); len(chunk) > 0 {
			preparedSeen = true
			if bytes.Contains(chunk, []byte("customer@example.com")) {
				t.Fatal("prepared body leaked original value")
			}
			if bytes.Contains(chunk, []byte("placeholder_instructions")) {
				t.Fatal("the default wrapper was added to a custom note")
			}
			if !bytes.Contains(chunk, []byte("Keep tokens exactly.")) || !bytes.Contains(chunk, []byte("__TEAM_MASK-PII.")) {
				t.Fatalf("plugin did not apply configured placeholder settings: %s", chunk)
			}
		}
		if chunk := response.GetResponseChunk(); len(chunk) > 0 {
			responseRestored = true
			if !bytes.Contains(chunk, []byte("customer@example.com")) {
				t.Fatal("response placeholder was not restored")
			}
		}
	}
	if !preparedSeen || !responseRestored {
		t.Fatalf("prepared body seen=%v restored response=%v", preparedSeen, responseRestored)
	}
	if server.completed.Load() != 1 {
		t.Fatal("successful Process was not counted")
	}
}

type testProcessStream struct {
	ctx       context.Context
	requests  []*pluginv1.ContentProcessRequest
	index     int
	responses []*pluginv1.ContentProcessResponse
}

func TestProcessRestoresPriorContextThroughScopedResolver(t *testing.T) {
	config, err := parseConfig([]byte(`{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mapping_ttl_seconds":86400,"policy":{"personal":true},"placeholder_tag":"TEAM_MASK"}`), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	identity := &pluginv1.ContentRequestStart{UserId: 21, ApiKeyId: 34, GroupId: 55, Protocol: "chat", Path: "/v1/chat/completions", MaxBodyBytes: 1 << 20}
	scopeKey := deriveKey(config.key, "placeholder", identity)
	priorEngine, err := masking.NewEngine(scopeKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := priorEngine.MaskJSON([]byte(`{"messages":[{"role":"user","content":"customer@example.com"}]}`), "chat", config.config.Policy); err != nil {
		t.Fatal(err)
	}
	var placeholder string
	for placeholder = range priorEngine.Mappings() {
	}
	host := newMemoryHost()
	priorStore, _, err := newMappingStore(context.Background(), host, config, identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := priorStore.persist(priorEngine.Mappings()); err != nil {
		t.Fatal(err)
	}

	requestBody := []byte(`{"messages":[{"role":"user","content":"Continue using the same customer."}]}`)
	responseBody := []byte(`{"choices":[{"message":{"content":"Contact ` + placeholder + ` again."}}]}`)
	server := New()
	server.config.Store(config)
	server.host = host
	stream := &testProcessStream{ctx: context.Background(), requests: []*pluginv1.ContentProcessRequest{
		{Frame: &pluginv1.ContentProcessRequest_Start{Start: identity}},
		{Frame: &pluginv1.ContentProcessRequest_BodyChunk{BodyChunk: requestBody}},
		{Frame: &pluginv1.ContentProcessRequest_BodyEnd{BodyEnd: true}},
		{Frame: &pluginv1.ContentProcessRequest_ResponseStart{ResponseStart: &pluginv1.ContentResponseStart{StatusCode: 200, Headers: map[string]*pluginv1.HeaderValues{"Content-Type": {Values: []string{"application/json"}}}}}},
		{Frame: &pluginv1.ContentProcessRequest_ResponseChunk{ResponseChunk: responseBody}},
		{Frame: &pluginv1.ContentProcessRequest_ResponseEnd{ResponseEnd: true}},
	}}
	if err := server.Process(stream); err != nil {
		t.Fatalf("Process: %v", err)
	}
	restored := false
	for _, response := range stream.responses {
		if decision := response.GetDecision(); decision != nil && !decision.Allowed {
			t.Fatalf("request denied: %s", decision.Message)
		}
		if chunk := response.GetResponseChunk(); len(chunk) > 0 {
			if !bytes.Contains(chunk, []byte("customer@example.com")) {
				t.Fatal("prior-context placeholder was not restored")
			}
			restored = true
		}
	}
	if !restored {
		t.Fatal("response mapping was not returned")
	}
}

func TestProcessCancellationAndStorageFailureFailClosed(t *testing.T) {
	server := New()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelled := &testProcessStream{ctx: ctx}
	if err := server.Process(cancelled); status.Code(err) != codes.Canceled {
		t.Fatalf("canceled stream error = %v, want canceled", err)
	}
	if server.active.Load() != 0 || len(cancelled.responses) != 0 {
		t.Fatal("canceled processing leaked an active session or emitted content")
	}
	if server.canceled.Load() != 1 || server.failed.Load() != 0 {
		t.Fatalf("canceled stream counted as canceled=%d failed=%d", server.canceled.Load(), server.failed.Load())
	}

	config, err := parseConfig([]byte(`{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mapping_ttl_seconds":86400,"policy":{"personal":true}}`), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	identity := &pluginv1.ContentRequestStart{UserId: 5, ApiKeyId: 9, GroupId: 13, Protocol: "chat", Path: "/v1/chat/completions", MaxBodyBytes: 1 << 20}
	host := newMemoryHost()
	host.fail = true
	server = New()
	server.config.Store(config)
	server.host = host
	requestBody := []byte(`{"messages":[{"role":"user","content":"customer@example.com"}]}`)
	stream := &testProcessStream{ctx: context.Background(), requests: []*pluginv1.ContentProcessRequest{
		{Frame: &pluginv1.ContentProcessRequest_Start{Start: identity}},
		{Frame: &pluginv1.ContentProcessRequest_BodyChunk{BodyChunk: requestBody}},
		{Frame: &pluginv1.ContentProcessRequest_BodyEnd{BodyEnd: true}},
	}}
	if err := server.Process(stream); err != nil {
		t.Fatalf("storage failure should produce a safe denial decision: %v", err)
	}
	if len(stream.responses) != 1 || stream.responses[0].GetDecision() == nil || stream.responses[0].GetDecision().Allowed {
		t.Fatal("mapping storage failure did not deny before any upstream-ready body was emitted")
	}
	if server.active.Load() != 0 {
		t.Fatal("failed request left an active session")
	}
}

func TestProcessRelaysOversizedResponsePartWithoutFailing(t *testing.T) {
	config, err := parseConfig([]byte(`{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mapping_ttl_seconds":86400,"policy":{"personal":true},"placeholder_tag":"TEAM_MASK"}`), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	identity := &pluginv1.ContentRequestStart{UserId: 5, ApiKeyId: 9, GroupId: 13, Protocol: "chat", Path: "/v1/chat/completions", MaxBodyBytes: 1 << 20}
	requestBody := []byte(`{"messages":[{"role":"user","content":"contact customer@example.com"}]}`)
	engine, err := masking.NewEngineWithPlaceholderTag(deriveKey(config.key, "placeholder", identity), nil, config.config.placeholderTag())
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := engine.MaskJSON(requestBody, "chat", config.config.Policy)
	if err != nil {
		t.Fatal(err)
	}
	var placeholder string
	for placeholder = range engine.Mappings() {
	}
	if placeholder == "" || bytes.Contains(prepared.Body, []byte("customer@example.com")) {
		t.Fatal("request was not masked")
	}
	// One SSE event above the writer's 1 MiB parse guard: it must reach the
	// client as it came instead of failing the response.
	event := []byte(`data: {"choices":[{"delta":{"content":"` + strings.Repeat("x", 1200<<10) + placeholder + `"}}]}` + "\r\n\r\n")
	frames := []*pluginv1.ContentProcessRequest{
		{Frame: &pluginv1.ContentProcessRequest_Start{Start: identity}},
		{Frame: &pluginv1.ContentProcessRequest_BodyChunk{BodyChunk: requestBody}},
		{Frame: &pluginv1.ContentProcessRequest_BodyEnd{BodyEnd: true}},
		{Frame: &pluginv1.ContentProcessRequest_ResponseStart{ResponseStart: &pluginv1.ContentResponseStart{StatusCode: 200, Headers: map[string]*pluginv1.HeaderValues{"Content-Type": {Values: []string{"text/event-stream"}}}}}},
	}
	for offset := 0; offset < len(event); offset += pluginv1.ContentMaxChunkBytes {
		end := min(offset+pluginv1.ContentMaxChunkBytes, len(event))
		frames = append(frames, &pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_ResponseChunk{ResponseChunk: event[offset:end]}})
	}
	frames = append(frames, &pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_ResponseEnd{ResponseEnd: true}})
	server := New()
	server.config.Store(config)
	server.host = newMemoryHost()
	stream := &testProcessStream{ctx: context.Background(), requests: frames}
	if err := server.Process(stream); err != nil {
		t.Fatalf("oversized response part failed the request: %v", err)
	}
	if failed := server.failed.Load(); failed != 0 {
		t.Fatalf("oversized response part counted as failed: %d", failed)
	}
	if completed := server.completed.Load(); completed != 1 {
		t.Fatalf("completed = %d, want 1", completed)
	}
	var relayed []byte
	for _, response := range stream.responses {
		relayed = append(relayed, response.GetResponseChunk()...)
	}
	if !bytes.Equal(relayed, event) {
		t.Fatal("oversized event was not relayed as it came")
	}
	if bytes.Contains(relayed, []byte("customer@example.com")) {
		t.Fatal("relayed event carried the original value")
	}
}

func TestProcessClientDisconnectIsCanceledNotFailed(t *testing.T) {
	config, err := parseConfig([]byte(`{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mapping_ttl_seconds":86400,"policy":{"personal":true}}`), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	identity := &pluginv1.ContentRequestStart{UserId: 5, ApiKeyId: 9, GroupId: 13, Protocol: "responses", Path: "/v1/responses", MaxBodyBytes: 1 << 20}
	requestBody := []byte(`{"input":"contact customer@example.com"}`)
	engine, err := masking.NewEngineWithPlaceholderTag(deriveKey(config.key, "placeholder", identity), nil, config.config.placeholderTag())
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := engine.MaskJSON(requestBody, "responses", config.config.Policy)
	if err != nil {
		t.Fatal(err)
	}
	var placeholder string
	for placeholder = range engine.Mappings() {
	}
	if placeholder == "" || bytes.Contains(prepared.Body, []byte("customer@example.com")) {
		t.Fatal("request was not masked")
	}
	// The gateway closes the stream without ResponseEnd when the client
	// disconnects, including right after the terminal response event.
	event := []byte(`data: {"type":"response.output_text.delta","delta":"` + placeholder + `"}` + "\n\n")
	server := New()
	server.config.Store(config)
	server.host = newMemoryHost()
	stream := &testProcessStream{ctx: context.Background(), requests: []*pluginv1.ContentProcessRequest{
		{Frame: &pluginv1.ContentProcessRequest_Start{Start: identity}},
		{Frame: &pluginv1.ContentProcessRequest_BodyChunk{BodyChunk: requestBody}},
		{Frame: &pluginv1.ContentProcessRequest_BodyEnd{BodyEnd: true}},
		{Frame: &pluginv1.ContentProcessRequest_ResponseStart{ResponseStart: &pluginv1.ContentResponseStart{StatusCode: 200, Headers: map[string]*pluginv1.HeaderValues{"Content-Type": {Values: []string{"text/event-stream"}}}}}},
		{Frame: &pluginv1.ContentProcessRequest_ResponseChunk{ResponseChunk: event}},
	}}
	if err := server.Process(stream); status.Code(err) != codes.Canceled {
		t.Fatalf("client disconnect error = %v, want canceled", err)
	}
	if server.canceled.Load() != 1 || server.failed.Load() != 0 || server.completed.Load() != 0 || server.active.Load() != 0 {
		t.Fatalf("client disconnect counted as canceled=%d failed=%d completed=%d active=%d",
			server.canceled.Load(), server.failed.Load(), server.completed.Load(), server.active.Load())
	}
	var relayed []byte
	for _, response := range stream.responses {
		relayed = append(relayed, response.GetResponseChunk()...)
	}
	if !bytes.Contains(relayed, []byte("customer@example.com")) {
		t.Fatal("response chunk before the disconnect was not restored")
	}
}

func (s *testProcessStream) Context() context.Context { return s.ctx }
func (s *testProcessStream) Recv() (*pluginv1.ContentProcessRequest, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if s.index >= len(s.requests) {
		return nil, io.EOF
	}
	request := s.requests[s.index]
	s.index++
	return request, nil
}
func (s *testProcessStream) Send(response *pluginv1.ContentProcessResponse) error {
	// gRPC copies a message onto the wire; the writer reuses its buffer, so
	// recorded chunks must be detached from it the same way.
	cloned, ok := proto.Clone(response).(*pluginv1.ContentProcessResponse)
	if !ok {
		return status.Error(codes.Internal, "unexpected process response type")
	}
	s.responses = append(s.responses, cloned)
	return nil
}
func (s *testProcessStream) SendMsg(message any) error {
	response, ok := message.(*pluginv1.ContentProcessResponse)
	if !ok {
		return errors.New("unexpected response type")
	}
	return s.Send(response)
}
func (s *testProcessStream) RecvMsg(message any) error {
	request, err := s.Recv()
	if err != nil {
		return err
	}
	target, ok := message.(*pluginv1.ContentProcessRequest)
	if !ok {
		return errors.New("unexpected request type")
	}
	proto.Reset(target)
	proto.Merge(target, request)
	return nil
}
func (*testProcessStream) SetHeader(metadata.MD) error  { return nil }
func (*testProcessStream) SendHeader(metadata.MD) error { return nil }
func (*testProcessStream) SetTrailer(metadata.MD)       {}
