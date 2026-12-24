package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func TestContentPreviewRejectsConcurrentProcess(t *testing.T) {
	manager := &PluginManager{}
	manager.previewMu.Lock()
	defer manager.previewMu.Unlock()
	_, err := manager.Preview(t.Context(), 7, []byte(`{}`), "sample", false)
	require.EqualError(t, err, "内容预览正在进行，请稍后重试")
}

func TestContentPreviewRequestLimits(t *testing.T) {
	fullConfig := []byte(`{"padding":"` + strings.Repeat("x", ContentPreviewConfigMaxBytes-len(`{"padding":""}`)) + `"}`)
	for _, test := range []struct {
		name   string
		config []byte
		text   string
		valid  bool
	}{
		{name: "object", config: []byte(`{}`), text: "sample", valid: true},
		{name: "config boundary", config: fullConfig, text: "sample", valid: true},
		{name: "config overflow", config: append(append([]byte(nil), fullConfig...), ' '), text: "sample"},
		{name: "canonical overflow", config: []byte(`{"padding":"` + strings.Repeat("<", ContentPreviewConfigMaxBytes/2) + `"}`), text: "sample"},
		{name: "text boundary", config: []byte(`{}`), text: strings.Repeat("界", ContentPreviewTextMaxBytes/3) + "a", valid: true},
		{name: "text overflow", config: []byte(`{}`), text: strings.Repeat("界", ContentPreviewTextMaxBytes/3) + "ab"},
		{name: "empty sample", config: []byte(`{}`)},
		{name: "invalid UTF8 sample", config: []byte(`{}`), text: string([]byte{0xff})},
		{name: "invalid UTF8 config", config: []byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'}, text: "sample"},
		{name: "null config", config: []byte(`null`), text: "sample"},
		{name: "array config", config: []byte(`[]`), text: "sample"},
		{name: "trailing value", config: []byte(`{} {}`), text: "sample"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := canonicalContentPreviewRequest(test.config, test.text)
			if test.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestContentPreviewConfigMatchesSave(t *testing.T) {
	installation := &PluginInstallation{ID: 9, Manifest: testPluginManifest(nil)}
	repo := &pluginConfigRepository{installation: installation}
	client := &contentConfigTestClient{}
	manager := &PluginManager{
		repo: repo, encryptor: pluginTokenEncryptor{},
		runtimes: map[int64]*pluginRuntime{9: {installation: installation, lifecycle: client}},
	}
	for _, test := range []struct {
		name  string
		draft string
		want  string
	}{
		{
			name:  "case-folded keys and duplicate policies",
			draft: `{"policy":{"secrets":true,"words":["discarded"]}, "policy":{"secrets":false}, "Policy":{"secrets":true}}`,
			want:  `{"Policy":{"secrets":true},"policy":{"secrets":false}}`,
		},
		{
			name:  "numbers after duplicate keys resolve",
			draft: `{"mapping_ttl_seconds":1e9999,"mapping_ttl_seconds":8.64e4}`,
			want:  `{"mapping_ttl_seconds":86400}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			preview, err := canonicalContentPreviewRequest([]byte(test.draft), "sample")
			require.NoError(t, err)
			decoded, err := DecodePluginConfig(strings.NewReader(test.draft))
			require.NoError(t, err)
			saved, err := manager.SaveConfig(t.Context(), installation.ID, decoded)
			require.NoError(t, err)
			require.Equal(t, test.want, string(preview))
			require.Equal(t, string(saved), string(preview))
		})
	}
}

func TestContentPreviewInstalledCapabilityAndBinding(t *testing.T) {
	host := PluginHostInfo{Version: "0.1.179"}
	for _, state := range []string{PluginStateDisabled, PluginStateEnabled} {
		installation := contentTestInstallation(7)
		installation.State = state
		installation.ConfigEncrypted = ""
		require.NoError(t, validateContentPreviewInstallation(installation, 7, host))
	}
	for _, test := range []struct {
		name   string
		change func(*PluginInstallation)
	}{
		{name: "transport capability", change: func(i *PluginInstallation) { i.Manifest = testPluginManifest(nil) }},
		{name: "foreign binding", change: func(i *PluginInstallation) { i.Bindings[0].PluginID = 8 }},
		{name: "foreign platform", change: func(i *PluginInstallation) { i.Bindings[0].Platform = PlatformOpenAI }},
		{name: "missing binding", change: func(i *PluginInstallation) { i.Bindings = nil }},
		{name: "duplicate binding", change: func(i *PluginInstallation) { i.Bindings = append(i.Bindings, i.Bindings[0]) }},
		{name: "wrong identity", change: func(i *PluginInstallation) { i.PluginKey = "other.plugin" }},
		{name: "wrong package version", change: func(i *PluginInstallation) { i.Version = "99.0.0" }},
		{name: "incompatible content API", change: func(i *PluginInstallation) { i.Manifest.Requires.ContentAPI++ }},
		{name: "incompatible host", change: func(i *PluginInstallation) { i.Manifest.Requires.Sub2API = ">=99.0.0" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			installation := contentTestInstallation(7)
			test.change(installation)
			manager := NewPluginManager(&contentManagerTestRepo{installations: []*PluginInstallation{installation}}, nil, nil, host, nil)
			_, err := manager.Preview(t.Context(), 7, []byte(`{}`), "sample", false)
			require.EqualError(t, err, "内容预览失败，请检查配置或重试")
			require.Empty(t, manager.runtimes)
			require.Nil(t, manager.contentRoute.Load())
		})
	}
	require.Error(t, validateContentPreviewInstallation(contentTestInstallation(7), 8, host))
	require.Error(t, validateContentPreviewInstallation(nil, 7, host))
}

type contentPreviewTestServer struct {
	pluginv1.UnimplementedContentPluginServer
	preview func(context.Context, *pluginv1.ContentPreviewRequest) (*pluginv1.ContentPreviewResponse, error)
}

func (s *contentPreviewTestServer) Preview(ctx context.Context, request *pluginv1.ContentPreviewRequest) (*pluginv1.ContentPreviewResponse, error) {
	if s.preview == nil {
		return s.UnimplementedContentPluginServer.Preview(ctx, request)
	}
	return s.preview(ctx, request)
}

func contentPreviewRuntime(t *testing.T, server pluginv1.ContentPluginServer) *pluginRuntime {
	t.Helper()
	listener := bufconn.Listen(1024 * 1024)
	grpcServer := grpc.NewServer()
	pluginv1.RegisterContentPluginServer(grpcServer, server)
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(grpcServer.Stop)
	conn, err := grpc.NewClient("passthrough:///content-preview", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return &pluginRuntime{content: pluginv1.NewContentPluginClient(conn)}
}

func TestContentPreviewRPCUsesDraftAndExplicitExternalConsent(t *testing.T) {
	for _, allowExternal := range []bool{false, true} {
		runtime := contentPreviewRuntime(t, &contentPreviewTestServer{preview: func(_ context.Context, request *pluginv1.ContentPreviewRequest) (*pluginv1.ContentPreviewResponse, error) {
			require.JSONEq(t, `{"draft":true}`, string(request.ConfigJson))
			require.Equal(t, "secret sample", request.Text)
			require.Equal(t, allowExternal, request.AllowExternal)
			return &pluginv1.ContentPreviewResponse{Text: "masked"}, nil
		}})
		result, err := runtime.preview(t.Context(), []byte(`{"draft":true}`), "secret sample", allowExternal)
		require.NoError(t, err)
		require.Equal(t, "masked", result.Text)
		require.NotNil(t, result.Hits)
		require.Empty(t, result.Hits)
	}
}

func TestContentPreviewOldPluginUnsupportedAndStaticErrors(t *testing.T) {
	runtime := contentPreviewRuntime(t, &contentPreviewTestServer{})
	_, err := runtime.preview(t.Context(), []byte(`{}`), "sample", false)
	require.ErrorIs(t, err, ErrContentPreviewUnsupported)
	_, err = (&pluginRuntime{}).preview(t.Context(), []byte(`{}`), "sample", false)
	require.ErrorIs(t, err, ErrContentPreviewUnsupported)
	runtime = contentPreviewRuntime(t, &contentPreviewTestServer{preview: func(context.Context, *pluginv1.ContentPreviewRequest) (*pluginv1.ContentPreviewResponse, error) {
		return nil, status.Error(codes.Internal, "preview-sensitive-canary")
	}})
	_, err = runtime.preview(t.Context(), []byte(`{}`), "sample", false)
	require.EqualError(t, err, "内容预览失败，请检查配置或重试")
	require.NotContains(t, err.Error(), "canary")
}

func TestContentPreviewResponseBoundsAndBlockedText(t *testing.T) {
	for _, test := range []struct {
		name   string
		result *pluginv1.ContentPreviewResponse
		valid  bool
	}{
		{name: "empty result", result: &pluginv1.ContentPreviewResponse{}, valid: true},
		{name: "text boundary", result: &pluginv1.ContentPreviewResponse{Text: strings.Repeat("x", contentPreviewOutputMaxBytes)}, valid: true},
		{name: "text overflow", result: &pluginv1.ContentPreviewResponse{Text: strings.Repeat("x", contentPreviewOutputMaxBytes+1)}},
		{name: "invalid text UTF8", result: &pluginv1.ContentPreviewResponse{Text: string([]byte{0xff})}},
		{name: "count boundary", result: &pluginv1.ContentPreviewResponse{Hits: []*pluginv1.ContentHit{{Kind: "api_key", Action: "mask", Count: contentPreviewMaxCount}}}, valid: true},
		{name: "negative count", result: &pluginv1.ContentPreviewResponse{Hits: []*pluginv1.ContentHit{{Kind: "api_key", Action: "mask", Count: -1}}}},
		{name: "count overflow", result: &pluginv1.ContentPreviewResponse{Hits: []*pluginv1.ContentHit{{Kind: "api_key", Action: "mask", Count: contentPreviewMaxCount + 1}}}},
		{name: "nil hit", result: &pluginv1.ContentPreviewResponse{Hits: []*pluginv1.ContentHit{nil}}},
		{name: "unsafe label", result: &pluginv1.ContentPreviewResponse{Hits: []*pluginv1.ContentHit{{Kind: "sample\ncanary", Action: "mask", Count: 1}}}},
		{name: "long label", result: &pluginv1.ContentPreviewResponse{Hits: []*pluginv1.ContentHit{{Kind: strings.Repeat("x", 65), Action: "mask", Count: 1}}}},
		{name: "hit overflow", result: &pluginv1.ContentPreviewResponse{Hits: make([]*pluginv1.ContentHit, contentPreviewMaxHits+1)}},
		{name: "nil result"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateContentPreviewResponse(test.result)
			if test.valid {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, "内容插件返回了无效的预览结果")
			}
		})
	}
	runtime := contentPreviewRuntime(t, &contentPreviewTestServer{preview: func(context.Context, *pluginv1.ContentPreviewRequest) (*pluginv1.ContentPreviewResponse, error) {
		return &pluginv1.ContentPreviewResponse{Blocked: true, Text: "sensitive blocked text"}, nil
	}})
	result, err := runtime.preview(t.Context(), []byte(`{}`), "sample", false)
	require.NoError(t, err)
	require.True(t, result.Blocked)
	require.Empty(t, result.Text)
}

func TestContentPreviewRPCReceiveLimit(t *testing.T) {
	runtime := contentPreviewRuntime(t, &contentPreviewTestServer{preview: func(context.Context, *pluginv1.ContentPreviewRequest) (*pluginv1.ContentPreviewResponse, error) {
		return &pluginv1.ContentPreviewResponse{Text: strings.Repeat("x", contentPreviewRPCMaxBytes+1)}, nil
	}})
	_, err := runtime.preview(t.Context(), []byte(`{}`), "sample", false)
	require.EqualError(t, err, "内容预览失败，请检查配置或重试")
}

func TestContentPreviewStartupCancellationKillsPrivateProcess(t *testing.T) {
	binary := []byte("#!/bin/sh\nexec sleep 30\n")
	binaryPath := filepath.Join(t.TempDir(), "plugin")
	require.NoError(t, os.WriteFile(binaryPath, binary, 0o700))
	digest := sha256.Sum256(binary)
	installation := contentTestInstallation(7)
	installation.BinaryPath = binaryPath
	installation.BinarySHA256 = hex.EncodeToString(digest[:])
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	runtime, err := startPluginRuntimeWithProcessContext(ctx, ctx, installation, 5*time.Second, t.TempDir(), nil)
	if runtime != nil {
		runtime.kill()
	}
	require.Error(t, err)
	require.True(t, errors.Is(ctx.Err(), context.DeadlineExceeded))
	require.Less(t, time.Since(started), 2*time.Second)
}
