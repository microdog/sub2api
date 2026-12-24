package service

import (
	"context"
	"errors"
	"strings"
)

// PluginContentAdmissionRepository reads the enabled content binding and its
// configuration from one authoritative database statement snapshot.
type PluginContentAdmissionRepository interface {
	GetContentProcessingInstallation(context.Context) (*PluginInstallation, error)
}

func (m *PluginManager) contentAdmissionSnapshot(ctx context.Context) (*PluginInstallation, error) {
	repository, ok := m.repo.(PluginContentAdmissionRepository)
	if !ok {
		return nil, contentUnavailableError()
	}
	installation, err := repository.GetContentProcessingInstallation(ctx)
	if err != nil {
		return nil, contentUnavailableError()
	}
	if installation == nil {
		return nil, nil
	}
	if !hasEnabledCapabilityBinding(installation.Bindings, PluginCapabilityContentProcessor) ||
		validatePluginActivation(installation, PluginCapabilityContentProcessor,
			capabilityBindingRollout(installation.Bindings, PluginCapabilityContentProcessor)) != nil {
		return nil, contentUnavailableError()
	}
	return installation, nil
}

func validatePluginBinding(installation *PluginInstallation, capability string) error {
	if installation == nil || installation.Manifest.validateCapability() != nil ||
		installation.Manifest.capabilityID() != capability || !installation.Manifest.protocolCompatible() {
		return errors.New("插件能力声明或协议版本不兼容")
	}
	if len(installation.Bindings) != 1 {
		return errors.New("插件能力绑定与清单不一致")
	}
	declared := installation.Manifest.Capabilities[0]
	binding := installation.Bindings[0]
	if binding.Capability != capability || binding.Platform != declared.Platform || binding.AccountType != declared.AccountType ||
		(binding.PluginID != 0 && binding.PluginID != installation.ID) {
		return errors.New("插件能力绑定与清单不一致")
	}
	return nil
}

func validatePluginActivation(installation *PluginInstallation, capability string, rollout int) error {
	if err := validatePluginBinding(installation, capability); err != nil {
		return err
	}
	if capability == PluginCapabilityContentProcessor {
		if rollout != 100 {
			return errors.New("内容处理插件必须以 100% 比例启用")
		}
		if strings.TrimSpace(installation.ConfigEncrypted) == "" {
			return errors.New("请先保存内容插件配置，再启用内容处理")
		}
	}
	return nil
}

func hasEnabledPluginBinding(bindings []PluginBinding) bool {
	for _, binding := range bindings {
		if binding.Enabled {
			return true
		}
	}
	return false
}

func hasEnabledCapabilityBinding(bindings []PluginBinding, capability string) bool {
	for _, binding := range bindings {
		if binding.Enabled && binding.Capability == capability {
			return true
		}
	}
	return false
}

func capabilityBindingRollout(bindings []PluginBinding, capability string) int {
	for _, binding := range bindings {
		if binding.Capability == capability {
			return binding.RolloutPercent
		}
	}
	return 100
}
