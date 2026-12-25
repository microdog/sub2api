package service

import (
	"context"
	"errors"
)

// ContentPluginGroup describes participation when the installation is enabled.
// Group status and the global plugin switch are independent of this setting.
type ContentPluginGroup struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	Status   string `json:"status"`
	Enabled  bool   `json:"enabled"`
}

// PluginGroupScopeRepository stores exceptions on the installation, not in
// the plugin's secret configuration or its replaceable runtime bindings.
type PluginGroupScopeRepository interface {
	ListContentPluginGroups(ctx context.Context, pluginID int64) ([]ContentPluginGroup, error)
	SetContentPluginGroupEnabled(ctx context.Context, pluginID, groupID int64, enabled bool) error
}

var ErrContentGroupUnsupported = errors.New("仅内容处理插件支持按分组启用或停用")

func (m *PluginManager) contentGroupRepository(ctx context.Context, id int64) (PluginGroupScopeRepository, error) {
	installation, err := m.repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if validatePluginBinding(installation, PluginCapabilityContentProcessor) != nil {
		return nil, ErrContentGroupUnsupported
	}
	repo, ok := m.repo.(PluginGroupScopeRepository)
	if !ok {
		return nil, contentUnavailableError("group_scope_repository")
	}
	return repo, nil
}

func (m *PluginManager) ListContentPluginGroups(ctx context.Context, pluginID int64) ([]ContentPluginGroup, error) {
	repo, err := m.contentGroupRepository(ctx, pluginID)
	if err != nil {
		return nil, err
	}
	return repo.ListContentPluginGroups(ctx, pluginID)
}

func (m *PluginManager) SetContentPluginGroupEnabled(ctx context.Context, pluginID, groupID int64, enabled bool) error {
	repo, err := m.contentGroupRepository(ctx, pluginID)
	if err != nil {
		return err
	}
	return repo.SetContentPluginGroupEnabled(ctx, pluginID, groupID, enabled)
}
