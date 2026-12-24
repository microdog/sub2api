package repository

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func contentAdmissionRow(t *testing.T, id int64, encrypted string) (driver.Value, driver.Value) {
	t.Helper()
	manifest := service.PluginManifest{
		ID: "test.content", Version: "0.1.0",
		Capabilities: []service.PluginCapability{{ID: service.PluginCapabilityContentProcessor, Platform: "*", AccountType: "*"}},
	}
	record, err := json.Marshal(map[string]any{
		"id": id, "plugin_key": manifest.ID, "version": manifest.Version,
		"manifest": manifest, "binary_sha256": "digest", "config_encrypted": encrypted,
	})
	require.NoError(t, err)
	bindings, err := json.Marshal([]service.PluginBinding{{
		ID: id + 100, PluginID: id, Capability: service.PluginCapabilityContentProcessor,
		Platform: "*", AccountType: "*", Enabled: true, RolloutPercent: 100,
	}})
	require.NoError(t, err)
	return record, bindings
}

func TestPluginRepositoryContentAdmissionReadsIdentityConfigAndBindingsTogether(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() {
		mock.ExpectClose()
		assert.NoError(t, db.Close())
	}()
	repo := &pluginRepository{db: db}
	identity := service.ContentIdentity{UserID: 19, APIKeyID: 23, GroupID: 31}
	record, bindings := contentAdmissionRow(t, 7, "encrypted-generation-two")
	mock.ExpectQuery("SELECT jsonb_build_object").WithArgs(service.PluginCapabilityContentProcessor, identity.GroupID, identity.APIKeyID, identity.UserID).
		WillReturnRows(sqlmock.NewRows([]string{"installation", "bindings", "excluded"}).AddRow(record, bindings, true))
	installation, excluded, err := repo.GetContentProcessingInstallation(context.Background(), identity)
	require.NoError(t, err)
	require.NotNil(t, installation)
	assert.True(t, excluded)
	assert.EqualValues(t, 7, installation.ID)
	assert.Equal(t, "test.content", installation.PluginKey)
	assert.Equal(t, "encrypted-generation-two", installation.ConfigEncrypted)
	require.Len(t, installation.Bindings, 1)
	assert.EqualValues(t, 7, installation.Bindings[0].PluginID)
	assert.True(t, installation.Bindings[0].Enabled)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestPluginRepositoryContentAdmissionDisabledAndConflictingBindings(t *testing.T) {
	for _, conflicting := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "conflict"}[conflicting], func(t *testing.T) {
			db, mock, err := sqlmock.New()
			require.NoError(t, err)
			defer func() {
				mock.ExpectClose()
				assert.NoError(t, db.Close())
			}()
			identity := service.ContentIdentity{UserID: 19, APIKeyID: 23, GroupID: 31}
			rows := sqlmock.NewRows([]string{"installation", "bindings", "excluded"})
			if conflicting {
				first, firstBindings := contentAdmissionRow(t, 7, "first")
				second, secondBindings := contentAdmissionRow(t, 8, "second")
				rows.AddRow(first, firstBindings, true).AddRow(second, secondBindings, false)
			}
			mock.ExpectQuery("SELECT jsonb_build_object").WithArgs(service.PluginCapabilityContentProcessor, identity.GroupID, identity.APIKeyID, identity.UserID).
				WillReturnRows(rows)
			installation, excluded, err := (&pluginRepository{db: db}).GetContentProcessingInstallation(context.Background(), identity)
			assert.Nil(t, installation)
			assert.False(t, excluded)
			if conflicting {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.NoError(t, mock.ExpectationsWereMet())
		})
	}
}

func TestPluginRepositoryContentAdmissionPropagatesSnapshotFailures(t *testing.T) {
	for _, failure := range []string{"query", "rows", "decode", "unconfirmed exclusion"} {
		t.Run(failure, func(t *testing.T) {
			db, mock, err := sqlmock.New()
			require.NoError(t, err)
			defer func() {
				mock.ExpectClose()
				assert.NoError(t, db.Close())
			}()
			identity := service.ContentIdentity{UserID: 19, APIKeyID: 23, GroupID: 31}
			expectation := mock.ExpectQuery("SELECT jsonb_build_object").
				WithArgs(service.PluginCapabilityContentProcessor, identity.GroupID, identity.APIKeyID, identity.UserID)
			rows := sqlmock.NewRows([]string{"installation", "bindings", "excluded"})
			queryErr := errors.New("database unavailable")
			switch failure {
			case "query":
				expectation.WillReturnError(queryErr)
			case "rows":
				expectation.WillReturnRows(rows.AddRow("{}", "[]", true).RowError(0, queryErr))
			case "decode":
				expectation.WillReturnRows(rows.AddRow("{", "[]", true))
			case "unconfirmed exclusion":
				record, bindings := contentAdmissionRow(t, 7, "encrypted")
				expectation.WillReturnRows(rows.AddRow(record, bindings, nil))
			}
			installation, excluded, err := (&pluginRepository{db: db}).GetContentProcessingInstallation(context.Background(), identity)
			require.Error(t, err)
			assert.Nil(t, installation)
			assert.False(t, excluded)
			require.NoError(t, mock.ExpectationsWereMet())
		})
	}
}

func TestContentPluginGroupListReturnsEmptySlice(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() {
		mock.ExpectClose()
		assert.NoError(t, db.Close())
	}()
	mock.ExpectQuery("FROM sub2api_plugin_bindings").WithArgs(int64(7), service.PluginCapabilityContentProcessor).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "platform", "status", "enabled"}).AddRow(nil, nil, nil, nil, true))
	groups, err := (&pluginRepository{db: db}).ListContentPluginGroups(context.Background(), 7)
	require.NoError(t, err)
	require.Equal(t, []service.ContentPluginGroup{}, groups)
	require.NoError(t, mock.ExpectationsWereMet())
}
