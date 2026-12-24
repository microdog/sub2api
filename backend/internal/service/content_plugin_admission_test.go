package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type contentAdmissionTestRepo struct {
	PluginRepository
	current         *PluginInstallation
	excludedGroupID int64
	err             error
	reads           int
	afterRead       func()
}

func (r *contentAdmissionTestRepo) GetContentProcessingInstallation(_ context.Context, identity ContentIdentity) (*PluginInstallation, bool, error) {
	r.reads++
	if r.err != nil {
		return nil, false, r.err
	}
	excluded := r.excludedGroupID > 0 && r.excludedGroupID == identity.GroupID
	var snapshot *PluginInstallation
	if r.current != nil {
		copy := *r.current
		copy.Bindings = append([]PluginBinding(nil), r.current.Bindings...)
		snapshot = &copy
	}
	if r.afterRead != nil {
		r.afterRead()
	}
	return snapshot, excluded, nil
}

func TestContentPluginGroupExclusionUsesOnlyAuthoritativeScope(t *testing.T) {
	manager, runtime := contentSessionTestManager(t, nil)
	info := contentTestInfo()
	repo := &contentAdmissionTestRepo{current: runtime.installation, excludedGroupID: info.Identity.GroupID}
	manager.repo = repo
	// An unavailable local runtime must not disturb explicitly excluded
	// traffic. Other groups (including ungrouped keys) must still fail closed.
	manager.contentRoute.Store(nil)
	body := []byte(`{"input":"original"}`)
	session, prepared, err := manager.StartContentProcessing(t.Context(), info, body)
	require.NoError(t, err)
	require.Nil(t, session)
	require.Equal(t, body, prepared)
	for _, groupID := range []int64{0, info.Identity.GroupID + 1} {
		other := info
		other.Identity.GroupID = groupID
		_, prepared, err = manager.StartContentProcessing(t.Context(), other, body)
		require.Error(t, err)
		require.Nil(t, prepared)
	}
	// A stale exemption must not be reused once the group is enabled.
	repo.excludedGroupID = 0
	_, prepared, err = manager.StartContentProcessing(t.Context(), info, body)
	require.Error(t, err)
	require.Nil(t, prepared)
	repo.excludedGroupID = info.Identity.GroupID
	repo.current.Bindings[0].RolloutPercent = 50
	_, prepared, err = manager.StartContentProcessing(t.Context(), info, body)
	require.Error(t, err)
	require.Nil(t, prepared)
}

func TestContentPluginAdmissionCannotChangeGroupAfterSnapshot(t *testing.T) {
	manager, runtime := contentSessionTestManager(t, nil)
	info := contentTestInfo()
	admission, err := manager.ContentAdmission(t.Context(), info.Identity)
	require.NoError(t, err)
	require.NotNil(t, admission)
	info.Identity.GroupID++
	_, prepared, err := admission.Start(info, []byte(`{"input":"private"}`))
	require.Error(t, err)
	require.Nil(t, prepared)
	require.Zero(t, runtime.inFlight.Load())
}

func TestContentPluginAdmissionUsesAuthoritativeEnabledSnapshot(t *testing.T) {
	manager, runtime := contentSessionTestManager(t, nil)
	current := *runtime.installation
	current.Bindings = append([]PluginBinding(nil), runtime.installation.Bindings...)
	repo := &contentAdmissionTestRepo{current: &current}
	manager.repo = repo

	admission, err := manager.ContentAdmission(context.Background(), contentTestInfo().Identity)
	require.NoError(t, err)
	require.NotNil(t, admission)
	assert.Equal(t, 1, repo.reads)

	// A newer committed configuration rejects the stale local generation.
	current.ConfigEncrypted = "new-committed-config"
	admission, err = manager.ContentAdmission(context.Background(), contentTestInfo().Identity)
	require.Error(t, err)
	assert.Nil(t, admission)
	assert.Equal(t, 2, repo.reads)

	// Remote disable is authoritative even while the local process is running.
	repo.current = nil
	admission, err = manager.ContentAdmission(context.Background(), contentTestInfo().Identity)
	require.NoError(t, err)
	assert.Nil(t, admission)
	assert.False(t, runtime.draining.Load())

	// Remote enable must fail closed while this replica has no runtime route.
	repo.current = runtime.installation
	manager.contentRoute.Store(nil)
	admission, err = manager.ContentAdmission(context.Background(), contentTestInfo().Identity)
	require.Error(t, err)
	assert.Nil(t, admission)

	repo.err = errors.New("database-private-value")
	admission, err = manager.ContentAdmission(context.Background(), contentTestInfo().Identity)
	require.Error(t, err)
	assert.Nil(t, admission)
	assert.NotContains(t, err.Error(), "database-private-value")
}

func TestContentPluginAdmissionRejectsRouteChangeAfterSnapshot(t *testing.T) {
	manager, runtime := contentSessionTestManager(t, nil)
	repo := &contentAdmissionTestRepo{current: runtime.installation}
	manager.repo = repo
	admission, err := manager.ContentAdmission(context.Background(), contentTestInfo().Identity)
	require.NoError(t, err)
	require.NotNil(t, admission)
	manager.contentRoute.Store(&pluginRoute{pluginID: 7, capability: PluginCapabilityContentProcessor, unavailable: "replaced"})
	session, body, err := admission.Start(contentTestInfo(), []byte("private-value"))
	require.Error(t, err)
	assert.Nil(t, session)
	assert.Nil(t, body)
	assert.Zero(t, runtime.inFlight.Load())
	assert.Equal(t, 1, repo.reads)
}

func TestContentPluginAdmissionRemoteCommitAfterSnapshotPinsAdmittedGeneration(t *testing.T) {
	manager, runtime := contentSessionTestManager(t, nil)
	current := *runtime.installation
	repo := &contentAdmissionTestRepo{current: &current}
	manager.repo = repo
	repo.afterRead = func() {
		// This represents a commit after the database statement has produced its
		// consistent snapshot and before the local route comparison executes.
		newer := *repo.current
		newer.ConfigEncrypted = "new-committed-config"
		repo.current = &newer
		repo.afterRead = nil
	}
	admission, err := manager.ContentAdmission(context.Background(), contentTestInfo().Identity)
	require.NoError(t, err)
	require.NotNil(t, admission)
	assert.Same(t, runtime, admission.route.runtime)
	assert.Equal(t, 1, repo.reads)

	// A request beginning after that commit reads the newer config and fails
	// closed until reconciliation has installed the matching local generation.
	next, err := manager.ContentAdmission(context.Background(), contentTestInfo().Identity)
	require.Error(t, err)
	assert.Nil(t, next)
	assert.Equal(t, 2, repo.reads)
}

func TestContentPluginAdmissionRejectsInvalidEnabledBindings(t *testing.T) {
	manager, runtime := contentSessionTestManager(t, nil)
	current := *runtime.installation
	current.Bindings = append([]PluginBinding(nil), current.Bindings...)
	current.Bindings[0].RolloutPercent = 99
	manager.repo = &contentAdmissionTestRepo{current: &current}
	admission, err := manager.ContentAdmission(context.Background(), contentTestInfo().Identity)
	require.Error(t, err)
	assert.Nil(t, admission)
	current.Bindings[0].RolloutPercent = 100
	current.Bindings[0].Enabled = false
	admission, err = manager.ContentAdmission(context.Background(), contentTestInfo().Identity)
	require.Error(t, err)
	assert.Nil(t, admission)
}
