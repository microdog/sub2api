package service

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func contentTestManifest() PluginManifest {
	manifest := testPluginManifest(nil)
	manifest.ID = "test.content-processor"
	manifest.Requires.ContentAPI = pluginv1.ContentAPIVersion
	manifest.Capabilities = []PluginCapability{{ID: PluginCapabilityContentProcessor, Platform: "*", AccountType: "*"}}
	return manifest
}

func contentTestInstallation(id int64) *PluginInstallation {
	manifest := contentTestManifest()
	return &PluginInstallation{
		ID: id, PluginKey: manifest.ID, Version: manifest.Version, Manifest: manifest,
		ConfigEncrypted: "{}", State: PluginStateDisabled,
		Bindings: []PluginBinding{{PluginID: id, Capability: PluginCapabilityContentProcessor, Platform: "*", AccountType: "*", RolloutPercent: 100}},
	}
}

func TestContentPluginManifestAndVersionNegotiation(t *testing.T) {
	manifest := contentTestManifest()
	require.NoError(t, manifest.Validate())
	require.True(t, EvaluatePluginCompatibility(manifest, PluginHostInfo{Version: "0.1.179"}).Compatible)
	manifest.Requires.TransportAPI = 0
	require.NoError(t, manifest.Validate())
	manifest.Requires.ContentAPI++
	require.Error(t, manifest.Validate())
	assert.False(t, EvaluatePluginCompatibility(manifest, PluginHostInfo{Version: "0.1.179"}).Compatible)
	manifest = contentTestManifest()
	manifest.Capabilities[0].Platform = PlatformOpenAI
	require.Error(t, manifest.Validate())
	manifest = contentTestManifest()
	manifest.Capabilities = append(manifest.Capabilities, testPluginManifest(nil).Capabilities[0])
	require.Error(t, manifest.Validate())
}

func TestContentPluginRuntimeRejectsCapabilityIdentityAndVersions(t *testing.T) {
	installation := contentTestInstallation(7)
	info := &pluginv1.GetInfoResponse{
		PluginId: installation.PluginKey, PluginVersion: installation.Version,
		ProtocolVersion: pluginv1.ProtocolVersion, ContentApiVersion: pluginv1.ContentAPIVersion,
		Capabilities: []string{PluginCapabilityContentProcessor},
	}
	require.True(t, pluginRuntimeInfoMatches(installation, info))
	info.TransportApiVersion = 999 // Content API negotiation is independent.
	require.True(t, pluginRuntimeInfoMatches(installation, info))
	info.ContentApiVersion++
	assert.False(t, pluginRuntimeInfoMatches(installation, info))
	info.ContentApiVersion = pluginv1.ContentAPIVersion
	info.Capabilities = []string{PluginCapabilityOpenAIOAuthOutbound}
	assert.False(t, pluginRuntimeInfoMatches(installation, info))
	info.Capabilities = []string{PluginCapabilityContentProcessor, PluginCapabilityOpenAIOAuthOutbound}
	assert.False(t, pluginRuntimeInfoMatches(installation, info))
	info.Capabilities = []string{PluginCapabilityContentProcessor}
	info.PluginVersion = "9.9.9"
	assert.False(t, pluginRuntimeInfoMatches(installation, info))
	assert.False(t, pluginRuntimeInfoMatches(installation, nil))
}

func TestContentPluginActivationRequiresSavedConfigAndFullRollout(t *testing.T) {
	installation := contentTestInstallation(7)
	require.NoError(t, validatePluginActivation(installation, PluginCapabilityContentProcessor, 100))
	require.Error(t, validatePluginActivation(installation, PluginCapabilityContentProcessor, 99))
	installation.ConfigEncrypted = ""
	require.ErrorContains(t, validatePluginActivation(installation, PluginCapabilityContentProcessor, 100), "保存")
	installation.ConfigEncrypted = "{}"
	installation.Bindings[0].PluginID = 8
	require.Error(t, validatePluginActivation(installation, PluginCapabilityContentProcessor, 100))
	installation.Bindings[0].PluginID = 7
	installation.Bindings[0].Platform = PlatformOpenAI
	require.Error(t, validatePluginActivation(installation, PluginCapabilityContentProcessor, 100))
	assert.True(t, pluginAccountScopeFromManifest(installation.Manifest).Empty())
}

func TestContentPluginRoutesCoexistAndDetachIndependently(t *testing.T) {
	transportInstallation := &PluginInstallation{ID: 1, Manifest: testPluginManifest(nil)}
	contentInstallation := contentTestInstallation(2)
	transport := &pluginRuntime{installation: transportInstallation, done: make(chan struct{})}
	content := &pluginRuntime{installation: contentInstallation, done: make(chan struct{})}
	manager := &PluginManager{runtimes: make(map[int64]*pluginRuntime)}
	manager.publishRuntimeLocked(transportInstallation, transport)
	manager.publishRuntimeLocked(contentInstallation, content)
	require.Same(t, transport, manager.route.Load().runtime)
	require.Same(t, content, manager.contentRoute.Load().runtime)
	manager.publishUnavailableCapability(PluginCapabilityContentProcessor, 2, 100, "unavailable")
	assert.Same(t, transport, manager.route.Load().runtime)
	assert.False(t, transport.draining.Load())
	assert.Nil(t, manager.contentRoute.Load().runtime)
	assert.Same(t, transport, manager.runtimes[1])
	assert.NotContains(t, manager.runtimes, int64(2))
	manager.removeRuntimeLocked(2)
	assert.Same(t, transport, manager.route.Load().runtime)
	assert.Nil(t, manager.contentRoute.Load())
}

func TestContentPluginRuntimeDetachmentKeepsAdmissionClosed(t *testing.T) {
	installation := contentTestInstallation(7)
	installation.Bindings[0].Enabled = true
	runtime := &pluginRuntime{installation: installation, done: make(chan struct{})}
	manager := &PluginManager{repo: &contentManagerTestRepo{installations: []*PluginInstallation{installation}}, runtimes: map[int64]*pluginRuntime{7: runtime}}
	priorRoute := &pluginRoute{pluginID: 7, runtime: runtime, capability: PluginCapabilityContentProcessor, rolloutPercent: 100}
	manager.contentRoute.Store(priorRoute)

	// Pause the lifecycle operation immediately after runtime detachment, while
	// a concurrent gateway admission runs through its normal lock-free entry.
	manager.mu.Lock()
	stale := manager.detachCapabilityRuntimesLocked(PluginCapabilityContentProcessor)
	type admissionResult struct {
		enabled bool
		body    []byte
		err     error
	}
	admitted := make(chan admissionResult, 1)
	go func() {
		enabled := manager.ContentProcessingEnabled()
		session, body, err := manager.StartContentProcessing(context.Background(), contentTestInfo(), []byte("private-value"))
		if session != nil {
			session.Close()
		}
		admitted <- admissionResult{enabled: enabled, body: body, err: err}
	}()
	var result admissionResult
	select {
	case result = <-admitted:
	case <-time.After(time.Second):
		manager.mu.Unlock()
		t.Fatal("gateway admission blocked on the lifecycle mutex")
	}
	retainedRoute := manager.contentRoute.Load()
	manager.mu.Unlock()
	require.Len(t, stale, 1)
	assert.Same(t, priorRoute, retainedRoute)
	assert.True(t, result.enabled)
	require.Error(t, result.err)
	assert.Nil(t, result.body)

	manager.publishUnavailableCapability(PluginCapabilityContentProcessor, 7, 100, "unavailable")
	assert.True(t, manager.ContentProcessingEnabled())
	_, body, err := manager.StartContentProcessing(context.Background(), contentTestInfo(), []byte("private-value"))
	require.Error(t, err)
	assert.Nil(t, body)
	runtime.drain(time.Millisecond)
}

func TestContentPluginStaleFailureCannotDetachReplacement(t *testing.T) {
	installation := contentTestInstallation(7)
	old := &pluginRuntime{installation: installation, done: make(chan struct{})}
	replacement := &pluginRuntime{installation: installation, done: make(chan struct{})}
	manager := &PluginManager{runtimes: map[int64]*pluginRuntime{7: old}}
	oldRoute := &pluginRoute{pluginID: 7, runtime: old, capability: PluginCapabilityContentProcessor}
	manager.contentRoute.Store(oldRoute)
	manager.publishRuntimeLocked(installation, replacement)
	require.NoError(t, manager.markRuntimeUnavailable(oldRoute, "stale failure"))
	assert.Same(t, replacement, manager.contentRoute.Load().runtime)
	assert.Same(t, replacement, manager.runtimes[7])
	assert.False(t, replacement.draining.Load())
}

type contentManagerTestRepo struct {
	PluginRepository
	installations   []*PluginInstallation
	excludedGroupID int64
	listErr         error
	configErr       error
}

func (r *contentManagerTestRepo) List(context.Context) ([]*PluginInstallation, error) {
	return r.installations, r.listErr
}

func (r *contentManagerTestRepo) GetContentProcessingInstallation(_ context.Context, identity ContentIdentity) (*PluginInstallation, bool, error) {
	if r.listErr != nil {
		return nil, false, r.listErr
	}
	var enabled *PluginInstallation
	for _, installation := range r.installations {
		if !hasEnabledCapabilityBinding(installation.Bindings, PluginCapabilityContentProcessor) {
			continue
		}
		if enabled != nil {
			return nil, false, errors.New("conflicting content bindings")
		}
		copy := *installation
		copy.Bindings = append([]PluginBinding(nil), installation.Bindings...)
		enabled = &copy
	}
	return enabled, r.excludedGroupID > 0 && r.excludedGroupID == identity.GroupID, nil
}

func (r *contentManagerTestRepo) GetByID(_ context.Context, id int64) (*PluginInstallation, error) {
	for _, installation := range r.installations {
		if installation.ID == id {
			copy := *installation
			copy.Bindings = append([]PluginBinding(nil), installation.Bindings...)
			return &copy, nil
		}
	}
	return nil, errors.New("missing installation")
}

func (r *contentManagerTestRepo) UpdateConfig(_ context.Context, id int64, encrypted, _ string) error {
	if r.configErr != nil {
		return r.configErr
	}
	for _, installation := range r.installations {
		if installation.ID == id {
			installation.ConfigEncrypted = encrypted
			return nil
		}
	}
	return errors.New("missing installation")
}

type contentTestEncryptor struct{}

func (contentTestEncryptor) Encrypt(value string) (string, error) { return value, nil }
func (contentTestEncryptor) Decrypt(value string) (string, error) { return value, nil }

type contentConfigTestClient struct {
	pluginv1.LifecycleClient
	applied    [][]byte
	normalized []byte
	failOld    bool
}

func (c *contentConfigTestClient) ValidateConfig(_ context.Context, request *pluginv1.ValidateConfigRequest, _ ...grpc.CallOption) (*pluginv1.ValidateConfigResponse, error) {
	normalized := c.normalized
	if normalized == nil {
		normalized = request.ConfigJson
	}
	return &pluginv1.ValidateConfigResponse{Valid: true, NormalizedConfigJson: normalized}, nil
}

func (c *contentConfigTestClient) ApplyConfig(_ context.Context, request *pluginv1.ApplyConfigRequest, _ ...grpc.CallOption) (*pluginv1.ApplyConfigResponse, error) {
	c.applied = append(c.applied, append([]byte(nil), request.ConfigJson...))
	if c.failOld && string(request.ConfigJson) == `{"old":true}` {
		return nil, errors.New("apply failed")
	}
	return &pluginv1.ApplyConfigResponse{Applied: true}, nil
}

func (c *contentConfigTestClient) Health(context.Context, *pluginv1.HealthRequest, ...grpc.CallOption) (*pluginv1.HealthResponse, error) {
	return &pluginv1.HealthResponse{Healthy: true}, nil
}

type contentBootstrapTestClient struct {
	pluginv1.LifecycleClient
	calls   []string
	applied bool
	healthy bool
}

func (c *contentBootstrapTestClient) ValidateConfig(context.Context, *pluginv1.ValidateConfigRequest, ...grpc.CallOption) (*pluginv1.ValidateConfigResponse, error) {
	c.calls = append(c.calls, "validate")
	return &pluginv1.ValidateConfigResponse{Valid: true, NormalizedConfigJson: []byte(`{}`)}, nil
}

func (c *contentBootstrapTestClient) ApplyConfig(context.Context, *pluginv1.ApplyConfigRequest, ...grpc.CallOption) (*pluginv1.ApplyConfigResponse, error) {
	c.calls = append(c.calls, "apply")
	c.applied = true
	return &pluginv1.ApplyConfigResponse{Applied: true}, nil
}

func (c *contentBootstrapTestClient) Health(context.Context, *pluginv1.HealthRequest, ...grpc.CallOption) (*pluginv1.HealthResponse, error) {
	c.calls = append(c.calls, "health")
	return &pluginv1.HealthResponse{Healthy: c.applied && c.healthy}, nil
}

func TestContentPluginConfigurationGatesHealthAfterApply(t *testing.T) {
	for _, healthy := range []bool{false, true} {
		client := &contentBootstrapTestClient{healthy: healthy}
		runtime := &pluginRuntime{installation: contentTestInstallation(7), lifecycle: client}
		_, err := runtime.validateAndApplyNormalizedConfig(context.Background(), []byte(`{}`))
		if healthy {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
		}
		assert.Equal(t, []string{"validate", "apply", "health"}, client.calls)
	}
}

func TestContentPluginSavedConfigurationMustRemainNormalized(t *testing.T) {
	for _, test := range []struct {
		name       string
		saved      string
		normalized []byte
		valid      bool
	}{
		{name: "saved key", saved: `{"mapping_key":"saved"}`, valid: true},
		{name: "regenerated key", saved: `{"mapping_key":"saved"}`, normalized: []byte(`{"mapping_key":"generated"}`)},
		{name: "non-object", saved: `null`},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &contentConfigTestClient{normalized: test.normalized}
			runtime := &pluginRuntime{installation: contentTestInstallation(7), lifecycle: client}
			err := applySavedContentPluginConfig(context.Background(), runtime, []byte(test.saved))
			if test.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			if test.saved == "null" {
				assert.Empty(t, client.applied)
			}
		})
	}
}

func TestContentPluginConfigFailureRollsBackOnlyItsRuntime(t *testing.T) {
	for _, failRollback := range []bool{false, true} {
		t.Run(map[bool]string{false: "rollback", true: "unavailable"}[failRollback], func(t *testing.T) {
			installation := contentTestInstallation(7)
			installation.ConfigEncrypted = `{"old":true}`
			client := &contentConfigTestClient{failOld: failRollback}
			runtime := &pluginRuntime{installation: installation, lifecycle: client, done: make(chan struct{})}
			transportRoute := &pluginRoute{pluginID: 8}
			repo := &contentManagerTestRepo{installations: []*PluginInstallation{installation}, configErr: errors.New("database failed")}
			manager := &PluginManager{repo: repo, encryptor: contentTestEncryptor{}, runtimes: map[int64]*pluginRuntime{7: runtime}}
			manager.route.Store(transportRoute)
			manager.contentRoute.Store(&pluginRoute{pluginID: 7, runtime: runtime, capability: PluginCapabilityContentProcessor})
			err := manager.restoreRuntimeConfig(7, runtime, json.RawMessage(`{"old":true}`))
			if failRollback {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Len(t, client.applied, 1)
			assert.JSONEq(t, `{"old":true}`, string(client.applied[0]))
			assert.Same(t, transportRoute, manager.route.Load())
			if failRollback {
				assert.Nil(t, manager.contentRoute.Load().runtime)
			} else {
				assert.Same(t, runtime, manager.contentRoute.Load().runtime)
			}
		})
	}
}

func TestContentPluginReconcileDatabaseFailureBlocksBothCapabilities(t *testing.T) {
	manager := &PluginManager{repo: &contentManagerTestRepo{listErr: errors.New("database failed")}, runtimes: make(map[int64]*pluginRuntime)}
	require.Error(t, manager.reconcileOnce(context.Background()))
	require.NotNil(t, manager.route.Load())
	require.NotNil(t, manager.contentRoute.Load())
	assert.Nil(t, manager.route.Load().runtime)
	assert.Nil(t, manager.contentRoute.Load().runtime)
	assert.True(t, manager.ContentProcessingEnabled())
}

func TestContentPluginReconcileRejectsDisabledVersionDowngrade(t *testing.T) {
	installation := contentTestInstallation(7)
	installation.Bindings[0].Enabled = true
	installation.State = PluginStateEnabled
	installation.Manifest.Requires.ContentAPI = 0
	manager := &PluginManager{repo: &contentManagerTestRepo{installations: []*PluginInstallation{installation}}, runtimes: make(map[int64]*pluginRuntime)}
	require.Error(t, manager.reconcileOnce(context.Background()))
	require.NotNil(t, manager.contentRoute.Load())
	assert.Nil(t, manager.contentRoute.Load().runtime)
	assert.True(t, manager.ContentProcessingEnabled())
}

func TestContentPluginPackageIdentityIncludesManifest(t *testing.T) {
	first := contentTestInstallation(7)
	second := *first
	require.True(t, samePluginPackage(first, &second))
	second.Manifest = testPluginManifest(nil)
	assert.False(t, samePluginPackage(first, &second))
}

func TestContentPluginSessionCancellationReleasesDrainingRuntime(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	runtime := &pluginRuntime{done: make(chan struct{})}
	require.True(t, runtime.beginRequest())
	session := &ContentSession{ctx: ctx, cancel: cancel, runtime: runtime}
	context.AfterFunc(ctx, session.Close)
	runtime.draining.Store(true)
	assert.False(t, runtime.beginRequest())
	cancel()
	select {
	case <-runtime.done:
	case <-time.After(time.Second):
		t.Fatal("cancelled session retained runtime")
	}
	session.Close()
	assert.Zero(t, runtime.inFlight.Load())
}
