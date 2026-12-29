package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"google.golang.org/grpc"
)

// turnFailHost fails only the signed-turn records.
type turnFailHost struct{ *memoryHost }

func (h turnFailHost) KVGet(ctx context.Context, request *pluginv1.KVGetRequest, options ...grpc.CallOption) (*pluginv1.KVGetResponse, error) {
	if strings.Contains(request.Key, ".turn.") {
		return nil, errors.New("unavailable")
	}
	return h.memoryHost.KVGet(ctx, request, options...)
}

func (h turnFailHost) KVSet(ctx context.Context, request *pluginv1.KVSetRequest, options ...grpc.CallOption) (*pluginv1.KVSetResponse, error) {
	if strings.Contains(request.Key, ".turn.") {
		return nil, errors.New("unavailable")
	}
	return h.memoryHost.KVSet(ctx, request, options...)
}

// processTurn runs one request and response through a fresh server, and
// returns what the provider and the client were sent.
func processTurn(t *testing.T, host pluginv1.HostServiceClient, user int64, request, response string) (prepared, relayed []byte) {
	t.Helper()
	server := New()
	server.config.Store(fixtureConfig(t, `{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mapping_ttl_seconds":900,"policy":{"personal":true},"inject_placeholder_note":false}`))
	server.host = host
	stream := &testProcessStream{ctx: t.Context(), requests: []*pluginv1.ContentProcessRequest{
		{Frame: &pluginv1.ContentProcessRequest_Start{Start: &pluginv1.ContentRequestStart{UserId: user, ApiKeyId: 2, GroupId: 3, Protocol: "anthropic", Path: "/v1/messages", MaxBodyBytes: 1 << 20}}},
		{Frame: &pluginv1.ContentProcessRequest_BodyChunk{BodyChunk: []byte(request)}},
		{Frame: &pluginv1.ContentProcessRequest_BodyEnd{BodyEnd: true}},
		{Frame: &pluginv1.ContentProcessRequest_ResponseStart{ResponseStart: &pluginv1.ContentResponseStart{StatusCode: 200, Headers: map[string]*pluginv1.HeaderValues{"Content-Type": {Values: []string{"application/json"}}}}}},
		{Frame: &pluginv1.ContentProcessRequest_ResponseChunk{ResponseChunk: []byte(response)}},
		{Frame: &pluginv1.ContentProcessRequest_ResponseEnd{ResponseEnd: true}},
	}}
	if err := server.Process(stream); err != nil {
		t.Fatalf("Process: %v", err)
	}
	for _, message := range stream.responses {
		if decision := message.GetDecision(); decision != nil && !decision.Allowed {
			t.Fatalf("request denied: %s", decision.Message)
		}
		prepared = append(prepared, message.GetPreparedBodyChunk()...)
		relayed = append(relayed, message.GetResponseChunk()...)
	}
	return prepared, relayed
}

func TestProcessReplaysSignedTurnsFromEncryptedRecords(t *testing.T) {
	const (
		masked = "customer@example.com"
		own    = "model@example.org"
		first  = `{"messages":[{"role":"user","content":"` + masked + `"}]}`
		done   = `{"type":"message","content":[]}`
	)
	turn := func(address string) string {
		return `[{"type":"thinking","thinking":"plan","signature":"sealed"},{"type":"tool_use","id":"t1","name":"send","input":{"to":"` + address + `","cc":"` + own + `"}}]`
	}
	for _, test := range []struct {
		name string
		host func(*memoryHost) pluginv1.HostServiceClient
		user int64
		kept bool
	}{
		{"replayed", func(h *memoryHost) pluginv1.HostServiceClient { return h }, 1, true},
		{"another user", func(h *memoryHost) pluginv1.HostServiceClient { return h }, 9, false},
		{"records unavailable", func(h *memoryHost) pluginv1.HostServiceClient { return turnFailHost{h} }, 1, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			memory := newMemoryHost()
			host := test.host(memory)
			prepared, _ := processTurn(t, host, 1, first, done)
			var body struct {
				Messages []struct {
					Content string `json:"content"`
				} `json:"messages"`
			}
			if err := json.Unmarshal(prepared, &body); err != nil || body.Messages[0].Content == masked {
				t.Fatalf("first request was not masked: %s (%v)", prepared, err)
			}
			placeholder := body.Messages[0].Content

			_, relayed := processTurn(t, host, 1, first, `{"type":"message","role":"assistant","content":`+turn(placeholder)+`}`)
			if !bytes.Contains(relayed, []byte(masked)) {
				t.Fatalf("response was not restored: %s", relayed)
			}
			for key, value := range memory.values {
				if bytes.Contains(value, []byte(placeholder)) || bytes.Contains(value, []byte(own)) || bytes.Contains(value, []byte("texts")) {
					t.Fatalf("record %s is stored in plaintext", key)
				}
				if memory.ttls[key] != 900 {
					t.Fatalf("record %s has retention %d", key, memory.ttls[key])
				}
			}

			prepared, _ = processTurn(t, host, test.user, `{"messages":[{"role":"assistant","content":`+turn(masked)+`}]}`, done)
			if bytes.Contains(prepared, []byte(masked)) {
				t.Fatalf("masked value went out: %s", prepared)
			}
			if kept := bytes.Contains(prepared, []byte(placeholder)) && bytes.Contains(prepared, []byte(own)); kept != test.kept {
				t.Fatalf("turn kept as written = %v, want %v: %s", kept, test.kept, prepared)
			}
		})
	}
}
