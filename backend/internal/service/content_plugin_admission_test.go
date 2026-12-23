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
	current   *PluginInstallation
	err       error
	reads     int
	afterRead func()
}

func (r *contentAdmissionTestRepo) GetContentProcessingInstallation(context.Context) (*PluginInstallation, error) {
	r.reads++
	if r.err != nil {
		return nil, r.err
	}
	var snapshot *PluginInstallation
	if r.current != nil {
		copy := *r.current
		copy.Bindings = append([]PluginBinding(nil), r.current.Bindings...)
		snapshot = &copy
	}
	if r.afterRead != nil {
		r.afterRead()
	}
	return snapshot, nil
}

func TestContentPluginAdmissionUsesAuthoritativeEnabledSnapshot(t *testing.T) {
	manager, runtime := contentSessionTestManager(t, nil)
	current := *runtime.installation
	current.Bindings = append([]PluginBinding(nil), runtime.installation.Bindings...)
	repo := &contentAdmissionTestRepo{current: &current}
	manager.repo = repo

	admission, err := manager.ContentAdmission(context.Background())
	require.NoError(t, err)
	require.NotNil(t, admission)
	assert.Equal(t, 1, repo.reads)

	// A newer committed configuration rejects the stale local generation.
	current.ConfigEncrypted = "new-committed-config"
	admission, err = manager.ContentAdmission(context.Background())
	require.Error(t, err)
	assert.Nil(t, admission)
	assert.Equal(t, 2, repo.reads)

	// Remote disable is authoritative even while the local process is running.
	repo.current = nil
	admission, err = manager.ContentAdmission(context.Background())
	require.NoError(t, err)
	assert.Nil(t, admission)
	assert.False(t, runtime.draining.Load())

	// Remote enable must fail closed while this replica has no runtime route.
	repo.current = runtime.installation
	manager.contentRoute.Store(nil)
	admission, err = manager.ContentAdmission(context.Background())
	require.Error(t, err)
	assert.Nil(t, admission)

	repo.err = errors.New("database-private-value")
	admission, err = manager.ContentAdmission(context.Background())
	require.Error(t, err)
	assert.Nil(t, admission)
	assert.NotContains(t, err.Error(), "database-private-value")
}

func TestContentPluginAdmissionRejectsRouteChangeAfterSnapshot(t *testing.T) {
	manager, runtime := contentSessionTestManager(t, nil)
	repo := &contentAdmissionTestRepo{current: runtime.installation}
	manager.repo = repo
	admission, err := manager.ContentAdmission(context.Background())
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
	admission, err := manager.ContentAdmission(context.Background())
	require.NoError(t, err)
	require.NotNil(t, admission)
	assert.Same(t, runtime, admission.route.runtime)
	assert.Equal(t, 1, repo.reads)

	// A request beginning after that commit reads the newer config and fails
	// closed until reconciliation has installed the matching local generation.
	next, err := manager.ContentAdmission(context.Background())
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
	admission, err := manager.ContentAdmission(context.Background())
	require.Error(t, err)
	assert.Nil(t, admission)
	current.Bindings[0].RolloutPercent = 100
	current.Bindings[0].Enabled = false
	admission, err = manager.ContentAdmission(context.Background())
	require.Error(t, err)
	assert.Nil(t, admission)
}
