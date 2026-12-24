package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
)

type pluginRepository struct {
	db *sql.DB
}

func NewPluginRepository(db *sql.DB) service.PluginRepository {
	return &pluginRepository{db: db}
}

func (r *pluginRepository) List(ctx context.Context) ([]*service.PluginInstallation, error) {
	rows, err := r.db.QueryContext(ctx, pluginSelectSQL+` ORDER BY installed_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	plugins := make([]*service.PluginInstallation, 0)
	for rows.Next() {
		plugin, scanErr := scanPlugin(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		plugins = append(plugins, plugin)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, plugin := range plugins {
		bindings, bindingErr := r.listBindings(ctx, plugin.ID)
		if bindingErr != nil {
			return nil, bindingErr
		}
		plugin.Bindings = bindings
	}
	return plugins, nil
}

// GetContentProcessingInstallation returns the installation, complete binding
// list and group exclusion from a single PostgreSQL statement snapshot.
func (r *pluginRepository) GetContentProcessingInstallation(ctx context.Context, identity service.ContentIdentity) (*service.PluginInstallation, bool, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT jsonb_build_object(
			'id', p.id, 'plugin_key', p.plugin_key, 'version', p.version,
			'manifest', p.manifest, 'binary_sha256', p.binary_sha256,
			'config_encrypted', p.config_encrypted
		), COALESCE((
			SELECT jsonb_agg(to_jsonb(binding) ORDER BY binding.id)
			FROM sub2api_plugin_bindings binding WHERE binding.plugin_id = p.id
		), '[]'::jsonb), CASE
			WHEN $2::bigint > 0 AND EXISTS (
				SELECT 1 FROM sub2api_plugin_group_exclusions e
				WHERE e.plugin_id = p.id AND e.group_id = $2
			) THEN (
				SELECT TRUE FROM api_keys k
				JOIN groups g ON g.id = k.group_id AND g.deleted_at IS NULL AND g.status = 'active'
				JOIN users u ON u.id = k.user_id AND u.deleted_at IS NULL AND u.status = 'active'
				WHERE k.id = $3 AND k.user_id = $4 AND k.group_id = $2 AND k.deleted_at IS NULL
				  -- As in gateway auth, expiry and quota checks belong to billing.
				  AND k.status IN ('active', 'expired', 'quota_exhausted')
				  -- Recheck validateAPIKeyGroupAllowed even for a cached key:
				  -- removing a grant need not change the key's group_id.
				  AND (g.subscription_type = 'subscription'
				       OR (NOT g.is_exclusive AND NOT u.restrict_public_groups)
				       OR EXISTS (
				           SELECT 1 FROM user_allowed_groups a
				           WHERE a.user_id = k.user_id AND a.group_id = k.group_id
				       ))
			)
			ELSE FALSE
		END
		FROM sub2api_plugin_installations p
		JOIN sub2api_plugin_bindings enabled ON enabled.plugin_id = p.id
		WHERE enabled.capability = $1 AND enabled.enabled = TRUE
		ORDER BY enabled.id
		LIMIT 2
	`, service.PluginCapabilityContentProcessor, identity.GroupID, identity.APIKeyID, identity.UserID)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rows.Close() }()
	var installation *service.PluginInstallation
	var exclusion sql.NullBool
	for rows.Next() {
		if installation != nil {
			return nil, false, fmt.Errorf("multiple enabled content plugin bindings")
		}
		var rawInstallation, rawBindings []byte
		if err := rows.Scan(&rawInstallation, &rawBindings, &exclusion); err != nil {
			return nil, false, err
		}
		// Explicitly select the public record fields plus encrypted config. Paths
		// and artifacts are unnecessary for admission and remain unmaterialized.
		var record struct {
			service.PluginInstallation
			ConfigEncrypted string `json:"config_encrypted"`
		}
		if err := json.Unmarshal(rawInstallation, &record); err != nil {
			return nil, false, fmt.Errorf("decode content plugin installation: %w", err)
		}
		record.PluginInstallation.ConfigEncrypted = record.ConfigEncrypted
		if err := json.Unmarshal(rawBindings, &record.Bindings); err != nil {
			return nil, false, fmt.Errorf("decode content plugin bindings: %w", err)
		}
		installation = &record.PluginInstallation
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	// The scalar subquery yields NULL when the cached identity no longer matches.
	if installation != nil && !exclusion.Valid {
		return nil, false, fmt.Errorf("内容处理插件分组身份与当前密钥不匹配")
	}
	return installation, exclusion.Bool, nil
}

func (r *pluginRepository) ListContentPluginGroups(ctx context.Context, pluginID int64) ([]service.ContentPluginGroup, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT g.id, g.name, g.platform, g.status, e.group_id IS NULL
		FROM sub2api_plugin_bindings b
		LEFT JOIN groups g ON g.deleted_at IS NULL
		LEFT JOIN sub2api_plugin_group_exclusions e ON e.group_id = g.id AND e.plugin_id = b.plugin_id
		WHERE b.plugin_id = $1 AND b.capability = $2
		ORDER BY g.sort_order, g.id
	`, pluginID, service.PluginCapabilityContentProcessor)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	// A surviving content binding yields one NULL group when the group list
	// is empty. No rows means the installation was removed or replaced.
	var groups []service.ContentPluginGroup
	for rows.Next() {
		var id sql.NullInt64
		var name, platform, status sql.NullString
		var enabled bool
		if err := rows.Scan(&id, &name, &platform, &status, &enabled); err != nil {
			return nil, err
		}
		if !id.Valid {
			groups = []service.ContentPluginGroup{}
			continue
		}
		groups = append(groups, service.ContentPluginGroup{
			ID: id.Int64, Name: name.String, Platform: platform.String, Status: status.String, Enabled: enabled,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if groups == nil {
		return nil, service.ErrPluginStateChanged
	}
	return groups, nil
}

func (r *pluginRepository) SetContentPluginGroupEnabled(ctx context.Context, pluginID, groupID int64, enabled bool) error {
	if pluginID <= 0 || groupID <= 0 {
		return service.ErrPluginStateChanged
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Serialize with other toggles and binding replacement on the installation.
	// Check the binding in a fresh snapshot after taking that lock.
	var lockedID int64
	if err := tx.QueryRowContext(ctx, `
		SELECT id FROM sub2api_plugin_installations WHERE id = $1 FOR UPDATE
	`, pluginID).Scan(&lockedID); err != nil {
		if err == sql.ErrNoRows {
			return service.ErrPluginStateChanged
		}
		return err
	}
	if err := tx.QueryRowContext(ctx, `
		SELECT g.id FROM groups g
		WHERE g.id = $2 AND g.deleted_at IS NULL AND EXISTS (
			SELECT 1 FROM sub2api_plugin_bindings b
			WHERE b.plugin_id = $1 AND b.capability = $3
		)
		FOR SHARE OF g
	`, pluginID, groupID, service.PluginCapabilityContentProcessor).Scan(&lockedID); err != nil {
		if err == sql.ErrNoRows {
			return service.ErrPluginStateChanged
		}
		return err
	}

	if enabled {
		_, err = tx.ExecContext(ctx, `
			DELETE FROM sub2api_plugin_group_exclusions WHERE plugin_id = $1 AND group_id = $2
		`, pluginID, groupID)
	} else {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO sub2api_plugin_group_exclusions (plugin_id, group_id) VALUES ($1, $2)
			ON CONFLICT (plugin_id, group_id) DO NOTHING
		`, pluginID, groupID)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

var _ service.PluginGroupScopeRepository = (*pluginRepository)(nil)

func (r *pluginRepository) GetByID(ctx context.Context, id int64) (*service.PluginInstallation, error) {
	plugin, err := scanPlugin(r.db.QueryRowContext(ctx, pluginSelectSQL+` WHERE id = $1`, id))
	if err != nil {
		return nil, err
	}
	plugin.Bindings, err = r.listBindings(ctx, plugin.ID)
	return plugin, err
}

func (r *pluginRepository) GetByKey(ctx context.Context, key string) (*service.PluginInstallation, error) {
	plugin, err := scanPlugin(r.db.QueryRowContext(ctx, pluginSelectSQL+` WHERE plugin_key = $1`, key))
	if err != nil {
		return nil, err
	}
	plugin.Bindings, err = r.listBindings(ctx, plugin.ID)
	return plugin, err
}

func (r *pluginRepository) Install(ctx context.Context, plugin *service.PluginInstallation, bindings []service.PluginBinding) (*service.PluginInstallation, error) {
	manifestJSON, err := json.Marshal(plugin.Manifest)
	if err != nil {
		return nil, fmt.Errorf("序列化插件清单: %w", err)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	row := tx.QueryRowContext(ctx, `
			INSERT INTO sub2api_plugin_installations (
				plugin_key, name, version, description, author, manifest, artifact_data,
				artifact_path, install_path, binary_path, binary_sha256,
				signature_status, state, last_error, installed_by, installed_at, updated_at
			) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11, $12, $13, '', $14, NOW(), NOW())
			ON CONFLICT (plugin_key) DO UPDATE SET
			name = EXCLUDED.name,
			version = EXCLUDED.version,
			description = EXCLUDED.description,
				author = EXCLUDED.author,
				manifest = EXCLUDED.manifest,
				artifact_data = EXCLUDED.artifact_data,
			artifact_path = EXCLUDED.artifact_path,
			install_path = EXCLUDED.install_path,
			binary_path = EXCLUDED.binary_path,
			binary_sha256 = EXCLUDED.binary_sha256,
			signature_status = EXCLUDED.signature_status,
			state = EXCLUDED.state,
			last_error = '',
			installed_by = EXCLUDED.installed_by,
			installed_at = NOW(),
			enabled_at = NULL,
			updated_at = NOW()
		WHERE sub2api_plugin_installations.state IN ('disabled', 'error', 'incompatible')
		  AND NOT EXISTS (
			SELECT 1 FROM sub2api_plugin_bindings b
			WHERE b.plugin_id = sub2api_plugin_installations.id AND b.enabled = TRUE
		  )
		RETURNING id
	`, plugin.PluginKey, plugin.Name, plugin.Version, plugin.Description, plugin.Author, manifestJSON, plugin.ArtifactData,
		plugin.ArtifactPath, plugin.InstallPath, plugin.BinaryPath, plugin.BinarySHA256,
		plugin.SignatureStatus, plugin.State, plugin.InstalledBy)
	var id int64
	if err := row.Scan(&id); err != nil {
		if err == sql.ErrNoRows {
			return nil, service.ErrPluginStateChanged
		}
		return nil, err
	}
	if err := replacePluginBindings(ctx, tx, id, bindings); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.GetByID(ctx, id)
}

func (r *pluginRepository) GetArtifact(ctx context.Context, id int64) ([]byte, error) {
	var artifact []byte
	err := r.db.QueryRowContext(ctx, `SELECT artifact_data FROM sub2api_plugin_installations WHERE id = $1`, id).Scan(&artifact)
	return artifact, err
}

func (r *pluginRepository) Delete(ctx context.Context, id int64, expectedBinarySHA256 string) error {
	result, err := r.db.ExecContext(ctx, `
		DELETE FROM sub2api_plugin_installations p
		WHERE p.id = $1 AND p.binary_sha256 = $2 AND p.state NOT IN ('starting', 'enabled')
		  AND NOT EXISTS (SELECT 1 FROM sub2api_plugin_bindings b WHERE b.plugin_id = p.id AND b.enabled = TRUE)
	`, id, expectedBinarySHA256)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return service.ErrPluginStateChanged
	}
	return nil
}

func (r *pluginRepository) BeginEnable(ctx context.Context, id int64, binarySHA256, expectedState string) error {
	result, err := r.db.ExecContext(ctx, `
		UPDATE sub2api_plugin_installations
		SET state = 'starting', last_error = '', updated_at = NOW()
		WHERE id = $1 AND binary_sha256 = $2 AND state = $3 AND state <> 'starting'
	`, id, binarySHA256, expectedState)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return service.ErrPluginStateChanged
	}
	return nil
}

func (r *pluginRepository) MarkRuntimeHealthy(ctx context.Context, id int64, binarySHA256, configEncrypted string) error {
	result, err := r.db.ExecContext(ctx, `
		UPDATE sub2api_plugin_installations p
		SET state = 'enabled', last_error = '', enabled_at = COALESCE(enabled_at, NOW()), updated_at = NOW()
		WHERE p.id = $1 AND p.binary_sha256 = $2 AND p.config_encrypted = $3
		  AND EXISTS (SELECT 1 FROM sub2api_plugin_bindings b WHERE b.plugin_id = p.id AND b.enabled = TRUE)
	`, id, binarySHA256, configEncrypted)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return service.ErrPluginStateChanged
	}
	return nil
}

func (r *pluginRepository) UpdateState(ctx context.Context, id int64, state, lastError string, enabledAt *time.Time, expectedBinarySHA256, expectedState string) error {
	result, err := r.db.ExecContext(ctx, `
		UPDATE sub2api_plugin_installations
		SET state = $2, last_error = $3, enabled_at = $4, updated_at = NOW()
		WHERE id = $1 AND binary_sha256 = $5 AND state = $6
	`, id, state, lastError, enabledAt, expectedBinarySHA256, expectedState)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return service.ErrPluginStateChanged
	}
	return nil
}

func (r *pluginRepository) UpdateConfig(ctx context.Context, id int64, encrypted, expectedBinarySHA256 string) error {
	result, err := r.db.ExecContext(ctx, `
		UPDATE sub2api_plugin_installations
		SET config_encrypted = $2, updated_at = NOW()
		WHERE id = $1 AND binary_sha256 = $3
	`, id, encrypted, expectedBinarySHA256)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return service.ErrPluginStateChanged
	}
	return nil
}

func (r *pluginRepository) UpdateBindingsAndState(
	ctx context.Context,
	pluginID int64,
	bindings []service.PluginBinding,
	state string,
	lastError string,
	enabledAt *time.Time,
	expectedState string,
	expectedBinarySHA256 string,
) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `
		UPDATE sub2api_plugin_installations
		SET state = $2, last_error = $3, enabled_at = $4, updated_at = NOW()
		WHERE id = $1 AND ($5 = '' OR state = $5) AND binary_sha256 = $6
	`, pluginID, state, lastError, enabledAt, expectedState, expectedBinarySHA256)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return service.ErrPluginStateChanged
	}
	if err := replacePluginBindings(ctx, tx, pluginID, bindings); err != nil {
		return err
	}
	return tx.Commit()
}

type pluginBindingExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func replacePluginBindings(ctx context.Context, executor pluginBindingExecutor, pluginID int64, bindings []service.PluginBinding) error {
	if _, err := executor.ExecContext(ctx, `DELETE FROM sub2api_plugin_bindings WHERE plugin_id = $1`, pluginID); err != nil {
		return err
	}
	for _, binding := range bindings {
		if _, err := executor.ExecContext(ctx, `
			INSERT INTO sub2api_plugin_bindings (
				plugin_id, capability, platform, account_type, enabled, rollout_percent, created_at, updated_at
			) VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW())
		`, pluginID, binding.Capability, binding.Platform, binding.AccountType, binding.Enabled, binding.RolloutPercent); err != nil {
			return err
		}
	}
	return nil
}

const pluginSelectSQL = `
	SELECT id, plugin_key, name, version, description, author, manifest,
	       artifact_path, install_path, binary_path, binary_sha256,
	       signature_status, state, config_encrypted, last_error,
	       installed_by, installed_at, enabled_at, updated_at
	FROM sub2api_plugin_installations`

type pluginScanner interface {
	Scan(dest ...any) error
}

func scanPlugin(scanner pluginScanner) (*service.PluginInstallation, error) {
	plugin := &service.PluginInstallation{}
	var manifestJSON []byte
	if err := scanner.Scan(
		&plugin.ID, &plugin.PluginKey, &plugin.Name, &plugin.Version, &plugin.Description,
		&plugin.Author, &manifestJSON, &plugin.ArtifactPath, &plugin.InstallPath,
		&plugin.BinaryPath, &plugin.BinarySHA256, &plugin.SignatureStatus, &plugin.State,
		&plugin.ConfigEncrypted, &plugin.LastError, &plugin.InstalledBy, &plugin.InstalledAt,
		&plugin.EnabledAt, &plugin.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(manifestJSON, &plugin.Manifest); err != nil {
		return nil, fmt.Errorf("解析插件清单: %w", err)
	}
	return plugin, nil
}

func (r *pluginRepository) listBindings(ctx context.Context, pluginID int64) ([]service.PluginBinding, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, plugin_id, capability, platform, account_type, enabled,
		       rollout_percent, created_at, updated_at
		FROM sub2api_plugin_bindings WHERE plugin_id = $1 ORDER BY id
	`, pluginID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	bindings := make([]service.PluginBinding, 0)
	for rows.Next() {
		var binding service.PluginBinding
		if err := rows.Scan(&binding.ID, &binding.PluginID, &binding.Capability, &binding.Platform,
			&binding.AccountType, &binding.Enabled, &binding.RolloutPercent,
			&binding.CreatedAt, &binding.UpdatedAt); err != nil {
			return nil, err
		}
		bindings = append(bindings, binding)
	}
	return bindings, rows.Err()
}

var _ service.PluginRepository = (*pluginRepository)(nil)
var _ service.PluginContentAdmissionRepository = (*pluginRepository)(nil)
