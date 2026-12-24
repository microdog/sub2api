//go:build integration

package repository

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

func TestPluginRepositoryLifecycleIsAtomicAndOptimistic(t *testing.T) {
	ctx := context.Background()
	repo := &pluginRepository{db: integrationDB}
	pluginKey := "local.test.repository-" + strings.ToLower(time.Now().Format("150405.000000000"))
	defer func() {
		_, _ = integrationDB.ExecContext(ctx, `DELETE FROM sub2api_plugin_installations WHERE plugin_key = $1`, pluginKey)
	}()

	manifest := service.PluginManifest{SchemaVersion: 1, ID: pluginKey, Name: "测试插件", Version: "1.0.0"}
	first := &service.PluginInstallation{
		PluginKey: pluginKey, Name: "测试插件", Version: "1.0.0", Manifest: manifest,
		ArtifactData: []byte("first-package"), ArtifactPath: "/tmp/first.s2plugin",
		InstallPath: "/tmp/first", BinaryPath: "/tmp/first/plugin",
		BinarySHA256: strings.Repeat("a", 64), SignatureStatus: service.PluginSignatureTrusted,
		State: service.PluginStateDisabled,
	}
	bindings := []service.PluginBinding{{
		Capability: service.PluginCapabilityOpenAIOAuthOutbound,
		Platform:   service.PlatformOpenAI, AccountType: service.AccountTypeOAuth,
		RolloutPercent: 100,
	}}
	installed, err := repo.Install(ctx, first, bindings)
	require.NoError(t, err)
	artifact, err := repo.GetArtifact(ctx, installed.ID)
	require.NoError(t, err)
	require.Equal(t, first.ArtifactData, artifact)

	require.NoError(t, repo.BeginEnable(ctx, installed.ID, first.BinarySHA256, service.PluginStateDisabled))
	bindings[0].Enabled = true
	now := time.Now()
	require.NoError(t, repo.UpdateBindingsAndState(
		ctx, installed.ID, bindings, service.PluginStateEnabled, "", &now,
		service.PluginStateStarting, first.BinarySHA256,
	))

	second := *first
	second.Version = "1.1.0"
	second.Manifest.Version = second.Version
	second.BinarySHA256 = strings.Repeat("b", 64)
	second.ArtifactData = []byte("second-package")
	_, err = repo.Install(ctx, &second, bindings)
	require.ErrorIs(t, err, service.ErrPluginStateChanged)

	bindings[0].Enabled = false
	require.NoError(t, repo.UpdateBindingsAndState(
		ctx, installed.ID, bindings, service.PluginStateDisabled, "", nil, "", first.BinarySHA256,
	))
	replaced, err := repo.Install(ctx, &second, bindings)
	require.NoError(t, err)
	require.Equal(t, installed.ID, replaced.ID)

	err = repo.Delete(ctx, replaced.ID, first.BinarySHA256)
	require.True(t, errors.Is(err, service.ErrPluginStateChanged))
	require.NoError(t, repo.Delete(ctx, replaced.ID, second.BinarySHA256))
}

func TestContentPluginGroupRepositoryLiveExclusions(t *testing.T) {
	ctx := context.Background()
	repo := &pluginRepository{db: integrationDB}
	replica := &pluginRepository{db: integrationDB}
	client := testEntClient(t)
	prefix := "content-scope-" + time.Now().Format("150405.000000000")

	user, err := client.User.Create().SetEmail(prefix + "@example.test").SetPasswordHash("integration").Save(ctx)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := integrationDB.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, user.ID)
		require.NoError(t, err)
	})
	createGroup := func(name, status string, sortOrder int) service.ContentPluginGroup {
		t.Helper()
		group, err := client.Group.Create().SetName(prefix + "-" + name).
			SetPlatform(service.PlatformAnthropic).SetStatus(status).SetSortOrder(sortOrder).Save(ctx)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := integrationDB.ExecContext(ctx, `DELETE FROM groups WHERE id = $1`, group.ID)
			require.NoError(t, err)
		})
		return service.ContentPluginGroup{
			ID: group.ID, Name: group.Name, Platform: group.Platform, Status: group.Status, Enabled: true,
		}
	}
	protectedGroup := createGroup("protected", service.StatusActive, 10)
	excludedGroup := createGroup("excluded", service.StatusActive, 10)
	inactiveGroup := createGroup("inactive", service.StatusDisabled, 9)
	createIdentity := func(name string, groupID int64) service.ContentIdentity {
		t.Helper()
		create := client.APIKey.Create().SetUserID(user.ID).SetName(name).SetKey(prefix + "-" + name)
		if groupID > 0 {
			create.SetGroupID(groupID)
		}
		key, err := create.Save(ctx)
		require.NoError(t, err)
		return service.ContentIdentity{UserID: user.ID, APIKeyID: key.ID, GroupID: groupID}
	}
	protected := createIdentity("protected", protectedGroup.ID)
	excluded := createIdentity("excluded", excludedGroup.ID)
	inactive := createIdentity("inactive", inactiveGroup.ID)
	ungrouped := createIdentity("ungrouped", 0)

	bindings := []service.PluginBinding{{
		Capability: service.PluginCapabilityContentProcessor, Platform: "*", AccountType: "*", RolloutPercent: 100,
	}}
	install := func(name string) *service.PluginInstallation {
		t.Helper()
		key := prefix + "-" + name
		manifest := service.PluginManifest{
			SchemaVersion: 1, ID: key, Name: name, Version: "1.0.0",
			Capabilities: []service.PluginCapability{{ID: service.PluginCapabilityContentProcessor, Platform: "*", AccountType: "*"}},
		}
		plugin, err := repo.Install(ctx, &service.PluginInstallation{
			PluginKey: key, Name: name, Version: manifest.Version, Manifest: manifest,
			ArtifactData: []byte(key), ArtifactPath: "/tmp/content.s2plugin", InstallPath: "/tmp/content", BinaryPath: "/tmp/content/plugin",
			BinarySHA256: strings.Repeat("a", 64), SignatureStatus: service.PluginSignatureTrusted, State: service.PluginStateDisabled,
		}, bindings)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := integrationDB.ExecContext(ctx, `DELETE FROM sub2api_plugin_installations WHERE id = $1`, plugin.ID)
			require.NoError(t, err)
		})
		return plugin
	}
	primary := install("primary")
	alternate := install("alternate")
	setActivation := func(plugin *service.PluginInstallation, platform string, enabled bool) {
		t.Helper()
		binding := bindings[0]
		binding.Platform = platform
		binding.Enabled = enabled
		state := service.PluginStateDisabled
		var enabledAt *time.Time
		if enabled {
			state = service.PluginStateEnabled
			now := time.Now()
			enabledAt = &now
		}
		require.NoError(t, repo.UpdateBindingsAndState(ctx, plugin.ID, []service.PluginBinding{binding},
			state, "", enabledAt, "", plugin.BinarySHA256))
	}
	admit := func(identity service.ContentIdentity, pluginID int64, wantExcluded bool) {
		t.Helper()
		installation, isExcluded, err := replica.GetContentProcessingInstallation(ctx, identity)
		require.NoError(t, err)
		if pluginID == 0 {
			require.Nil(t, installation)
		} else {
			require.NotNil(t, installation)
			require.Equal(t, pluginID, installation.ID)
			require.Len(t, installation.Bindings, 1)
			require.True(t, installation.Bindings[0].Enabled)
		}
		require.Equal(t, wantExcluded, isExcluded)
	}
	reject := func(identity service.ContentIdentity) {
		t.Helper()
		installation, isExcluded, err := replica.GetContentProcessingInstallation(ctx, identity)
		require.Error(t, err)
		require.Nil(t, installation)
		require.False(t, isExcluded)
	}
	listFixtureGroups := func(pluginID int64) []service.ContentPluginGroup {
		t.Helper()
		groups, err := replica.ListContentPluginGroups(ctx, pluginID)
		require.NoError(t, err)
		var fixtures []service.ContentPluginGroup
		for _, group := range groups {
			switch group.ID {
			case protectedGroup.ID, excludedGroup.ID, inactiveGroup.ID:
				fixtures = append(fixtures, group)
			}
		}
		return fixtures
	}

	require.Equal(t, []service.ContentPluginGroup{inactiveGroup, protectedGroup, excludedGroup}, listFixtureGroups(primary.ID))
	setActivation(primary, "*", true)
	admit(excluded, primary.ID, false)
	admit(inactive, primary.ID, false)
	require.NoError(t, repo.SetContentPluginGroupEnabled(ctx, primary.ID, excludedGroup.ID, false))
	require.NoError(t, replica.SetContentPluginGroupEnabled(ctx, primary.ID, excludedGroup.ID, false))
	admit(excluded, primary.ID, true)
	admit(protected, primary.ID, false)
	admit(ungrouped, primary.ID, false)
	require.NoError(t, repo.SetContentPluginGroupEnabled(ctx, primary.ID, excludedGroup.ID, true))
	require.NoError(t, replica.SetContentPluginGroupEnabled(ctx, primary.ID, excludedGroup.ID, true))
	admit(excluded, primary.ID, false)
	require.NoError(t, repo.SetContentPluginGroupEnabled(ctx, primary.ID, excludedGroup.ID, false))
	require.NoError(t, repo.SetContentPluginGroupEnabled(ctx, primary.ID, inactiveGroup.ID, false))
	// Saving an exception on an inactive group is allowed, but stale
	// credentials cannot make use of the exception while access is revoked.
	reject(inactive)
	require.NoError(t, client.Group.UpdateOneID(inactiveGroup.ID).SetStatus(service.StatusActive).Exec(ctx))
	admit(inactive, primary.ID, true)
	require.NoError(t, client.Group.UpdateOneID(inactiveGroup.ID).SetStatus(service.StatusDisabled).Exec(ctx))
	require.NoError(t, client.APIKey.UpdateOneID(excluded.APIKeyID).SetStatus(service.StatusAPIKeyDisabled).Exec(ctx))
	reject(excluded)
	require.NoError(t, client.APIKey.UpdateOneID(excluded.APIKeyID).SetStatus(service.StatusAPIKeyActive).Exec(ctx))
	require.NoError(t, client.User.UpdateOneID(user.ID).SetStatus(service.StatusDisabled).Exec(ctx))
	reject(excluded)
	require.NoError(t, client.User.UpdateOneID(user.ID).SetStatus(service.StatusActive).Exec(ctx))
	admit(excluded, primary.ID, true)
	users := NewUserRepository(client, integrationDB)
	require.NoError(t, client.Group.UpdateOneID(excludedGroup.ID).SetIsExclusive(true).Exec(ctx))
	reject(excluded)
	require.NoError(t, users.AddGroupToAllowedGroups(ctx, user.ID, excludedGroup.ID))
	admit(excluded, primary.ID, true)
	require.NoError(t, users.RemoveGroupFromUserAllowedGroups(ctx, user.ID, excludedGroup.ID))
	reject(excluded)
	require.NoError(t, client.Group.UpdateOneID(excludedGroup.ID).SetIsExclusive(false).Exec(ctx))
	require.NoError(t, client.User.UpdateOneID(user.ID).SetRestrictPublicGroups(true).Exec(ctx))
	reject(excluded)
	// Subscription groups use the gateway's subscription checks instead of
	// standard user_allowed_groups membership.
	require.NoError(t, client.Group.UpdateOneID(excludedGroup.ID).SetSubscriptionType(service.SubscriptionTypeSubscription).Exec(ctx))
	admit(excluded, primary.ID, true)
	require.NoError(t, client.Group.UpdateOneID(excludedGroup.ID).SetSubscriptionType(service.SubscriptionTypeStandard).Exec(ctx))
	require.NoError(t, client.User.UpdateOneID(user.ID).SetRestrictPublicGroups(false).Exec(ctx))
	stillEnabled := []service.ContentPluginGroup{inactiveGroup, protectedGroup, excludedGroup}
	require.Equal(t, stillEnabled, listFixtureGroups(alternate.ID))
	excludedGroup.Enabled = false
	inactiveGroup.Enabled = false
	require.Equal(t, []service.ContentPluginGroup{inactiveGroup, protectedGroup, excludedGroup}, listFixtureGroups(primary.ID))

	const missingID int64 = 1 << 62
	for _, invalid := range []service.ContentIdentity{
		{UserID: 0, APIKeyID: excluded.APIKeyID, GroupID: excluded.GroupID},
		{UserID: missingID, APIKeyID: excluded.APIKeyID, GroupID: excluded.GroupID},
		{UserID: user.ID, APIKeyID: -1, GroupID: excluded.GroupID},
		{UserID: user.ID, APIKeyID: missingID, GroupID: excluded.GroupID},
		{UserID: user.ID, APIKeyID: ungrouped.APIKeyID, GroupID: excluded.GroupID},
	} {
		reject(invalid)
	}
	admit(service.ContentIdentity{UserID: user.ID, APIKeyID: excluded.APIKeyID, GroupID: -1}, primary.ID, false)
	for _, enabled := range []bool{false, true} {
		require.ErrorIs(t, repo.SetContentPluginGroupEnabled(ctx, missingID, excludedGroup.ID, enabled), service.ErrPluginStateChanged)
		require.ErrorIs(t, repo.SetContentPluginGroupEnabled(ctx, primary.ID, missingID, enabled), service.ErrPluginStateChanged)
		require.ErrorIs(t, repo.SetContentPluginGroupEnabled(ctx, primary.ID, 0, enabled), service.ErrPluginStateChanged)
	}

	require.NoError(t, client.APIKey.UpdateOneID(excluded.APIKeyID).SetGroupID(protectedGroup.ID).Exec(ctx))
	reject(excluded)
	rebound := excluded
	rebound.GroupID = protectedGroup.ID
	admit(rebound, primary.ID, false)
	require.NoError(t, client.APIKey.UpdateOneID(excluded.APIKeyID).SetGroupID(excludedGroup.ID).Exec(ctx))
	admit(excluded, primary.ID, true)
	deletedKey := createIdentity("deleted-key", excludedGroup.ID)
	_, err = integrationDB.ExecContext(ctx, `UPDATE api_keys SET deleted_at = NOW() WHERE id = $1`, deletedKey.APIKeyID)
	require.NoError(t, err)
	reject(deletedKey)
	_, err = integrationDB.ExecContext(ctx, `UPDATE groups SET status = 'active', deleted_at = NOW() WHERE id = $1`, inactiveGroup.ID)
	require.NoError(t, err)
	reject(inactive)
	require.Equal(t, []service.ContentPluginGroup{protectedGroup, excludedGroup}, listFixtureGroups(primary.ID))
	for _, enabled := range []bool{false, true} {
		require.ErrorIs(t, repo.SetContentPluginGroupEnabled(ctx, primary.ID, inactiveGroup.ID, enabled), service.ErrPluginStateChanged)
	}

	setActivation(alternate, service.PlatformOpenAI, true)
	reject(excluded)
	setActivation(alternate, "*", false)
	setActivation(primary, "*", false)
	admit(excluded, 0, false)
	require.NoError(t, repo.SetContentPluginGroupEnabled(ctx, primary.ID, protectedGroup.ID, false))
	setActivation(alternate, "*", true)
	admit(protected, alternate.ID, false)
	admit(excluded, alternate.ID, false)
	setActivation(alternate, "*", false)

	replacement := *primary
	replacement.Version = "1.1.0"
	replacement.Manifest.Version = replacement.Version
	replacement.BinarySHA256 = strings.Repeat("b", 64)
	replacement.ArtifactData = []byte("replacement-package")
	updated, err := repo.Install(ctx, &replacement, bindings)
	require.NoError(t, err)
	require.Equal(t, primary.ID, updated.ID)
	setActivation(updated, "*", true)
	admit(excluded, updated.ID, true)

	transportBinding := service.PluginBinding{
		Capability: service.PluginCapabilityOpenAIOAuthOutbound, Platform: service.PlatformOpenAI, AccountType: service.AccountTypeOAuth,
	}
	transport := *alternate
	transport.ArtifactData = []byte("transport-package")
	transport.Manifest.Capabilities = []service.PluginCapability{{
		ID: transportBinding.Capability, Platform: transportBinding.Platform, AccountType: transportBinding.AccountType,
	}}
	_, err = repo.Install(ctx, &transport, []service.PluginBinding{transportBinding})
	require.NoError(t, err)
	require.ErrorIs(t, repo.SetContentPluginGroupEnabled(ctx, alternate.ID, excludedGroup.ID, false), service.ErrPluginStateChanged)
	_, err = replica.ListContentPluginGroups(ctx, alternate.ID)
	require.ErrorIs(t, err, service.ErrPluginStateChanged)

	setActivation(updated, "*", false)
	require.NoError(t, repo.Delete(ctx, updated.ID, updated.BinarySHA256))
	_, err = replica.ListContentPluginGroups(ctx, updated.ID)
	require.ErrorIs(t, err, service.ErrPluginStateChanged)
}
