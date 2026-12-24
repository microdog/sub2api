package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"google.golang.org/grpc"
)

type aliasHost struct {
	*memoryHost
	getKeys []string
	lists   int
}

func (h *aliasHost) KVGet(ctx context.Context, req *pluginv1.KVGetRequest, options ...grpc.CallOption) (*pluginv1.KVGetResponse, error) {
	h.getKeys = append(h.getKeys, req.Key)
	return h.memoryHost.KVGet(ctx, req, options...)
}

func (h *aliasHost) KVList(context.Context, *pluginv1.KVListRequest, ...grpc.CallOption) (*pluginv1.KVListResponse, error) {
	h.lists++
	return nil, errors.New("mapping test permits direct lookups only")
}

func TestShapePluginUnavailableLookupDeniesBeforeForwarding(t *testing.T) {
	server := New()
	host := newMemoryHost()
	host.fail = true
	server.host = host
	server.config.Store(fixtureConfig(t, `{"policy":{"secrets":true}}`))
	stream := processText(t, server, "ghp_z0U"+strings.Repeat("a", 27))
	if stream.decision.Allowed || stream.decision.StatusCode != 503 || stream.prepared.Len() != 0 {
		t.Fatalf("lookup failure was not reported as unavailable: %v", stream.decision)
	}
}

func TestShapePluginReplayAfterReloadAndDisable(t *testing.T) {
	const configJSON = `{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mapping_ttl_seconds":86400,"policy":{"secrets":true,"keep_key_form":true},"inject_placeholder_note":true,"placeholder_note":"Keep generic tokens verbatim."}`
	const fixtureSuffix = "13456789yx-MN_OPqr"
	const original = "glpat-Rc" + fixtureSuffix
	const unrecognized = "glpat-Xx" + fixtureSuffix
	host := &aliasHost{memoryHost: newMemoryHost()}
	identity := &pluginv1.ContentRequestStart{UserId: 5, ApiKeyId: 9, GroupId: 13, Protocol: "chat", MaxBodyBytes: 1 << 20}
	process := func(configJSON string, ids *pluginv1.ContentRequestStart, input, upstream string) (prepared, output []byte) {
		t.Helper()
		config, err := parseConfig([]byte(configJSON), nil, false)
		if err != nil {
			t.Fatal(err)
		}
		server := New()
		server.config.Store(config)
		server.host = host
		body, err := json.Marshal(map[string][]map[string]string{"messages": {{"role": "user", "content": input}}})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := json.Marshal(map[string]string{"output_text": upstream})
		if err != nil {
			t.Fatal(err)
		}
		stream := &testProcessStream{ctx: t.Context(), requests: []*pluginv1.ContentProcessRequest{
			{Frame: &pluginv1.ContentProcessRequest_Start{Start: ids}},
			{Frame: &pluginv1.ContentProcessRequest_BodyChunk{BodyChunk: body}},
			{Frame: &pluginv1.ContentProcessRequest_BodyEnd{BodyEnd: true}},
			{Frame: &pluginv1.ContentProcessRequest_ResponseStart{ResponseStart: &pluginv1.ContentResponseStart{StatusCode: 200}}},
			{Frame: &pluginv1.ContentProcessRequest_ResponseChunk{ResponseChunk: reply}},
			{Frame: &pluginv1.ContentProcessRequest_ResponseEnd{ResponseEnd: true}},
		}}
		if err := server.Process(stream); err != nil {
			t.Fatal(err)
		}
		for _, frame := range stream.responses {
			if decision := frame.GetDecision(); decision != nil && !decision.Allowed {
				t.Fatalf("request denied: %s", decision.Message)
			}
			prepared = append(prepared, frame.GetPreparedBodyChunk()...)
			output = append(output, frame.GetResponseChunk()...)
		}
		return prepared, output
	}
	prepared, _ := process(configJSON, identity, original, "ack")
	var upstream struct{ Messages []struct{ Content string } }
	if err := json.Unmarshal(prepared, &upstream); err != nil || len(upstream.Messages) != 1 {
		t.Fatalf("invalid shaped-only messages: %s (%v)", prepared, err)
	}
	alias := upstream.Messages[0].Content
	if !masking.IsKeyAlias(alias) || alias == original || len(alias) != len(original) || bytes.Contains(prepared, []byte("generic tokens")) {
		t.Fatalf("invalid shaped-only request: %s", prepared)
	}
	if len(host.getKeys) != 0 || len(host.values) != 1 {
		t.Fatal("ordinary key was looked up or shape was not stored directly")
	}
	var persistedKey string
	var ciphertext []byte
	for key, encrypted := range host.values {
		persistedKey, ciphertext = key, encrypted
		if strings.Contains(key, alias) || strings.Contains(key, original) || bytes.Contains(encrypted, []byte(original)) {
			t.Fatal("mapping key or value persisted plaintext material")
		}
	}
	off := strings.Replace(configJSON, `"keep_key_form":true`, `"keep_key_form":false`, 1)
	prepared, output := process(off, identity, alias, unrecognized+" "+alias)
	if !bytes.Equal(ciphertext, host.values[persistedKey]) {
		t.Fatal("reading a historical alias rewrote its encrypted mapping and refreshed its TTL")
	}
	if !bytes.Contains(prepared, []byte(alias)) || bytes.Contains(prepared, []byte("generic tokens")) || !bytes.Contains(output, []byte(unrecognized+" "+original)) {
		t.Fatalf("reload with mode disabled did not preserve and restore old alias: %s / %s", prepared, output)
	}
	foreign := &pluginv1.ContentRequestStart{UserId: 5, ApiKeyId: 10, GroupId: 13, Protocol: "chat", MaxBodyBytes: 1 << 20}
	prepared, output = process(off, foreign, alias, alias)
	if bytes.Contains(prepared, []byte(alias)) || !bytes.Contains(prepared, []byte(masking.DefaultPlaceholderTag)) || !bytes.Contains(output, []byte(alias)) || bytes.Contains(output, []byte(original)) {
		t.Fatalf("other tenant trusted the alias: %s / %s", prepared, output)
	}
	if len(host.getKeys) != 2 || host.getKeys[0] == host.getKeys[1] || host.lists != 0 {
		t.Fatal("expected one distinct scoped lookup in each follow-up request and no enumeration")
	}
	for _, key := range host.getKeys {
		if strings.Contains(key, alias) || strings.Contains(key, unrecognized) {
			t.Fatal("host saw an alias or ordinary key in plaintext")
		}
	}
}
