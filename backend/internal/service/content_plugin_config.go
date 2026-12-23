package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Content configuration is staged in a private process so requests can only
// observe mapping keys already persisted in the host's encrypted configuration.
func (m *PluginManager) saveContentPluginConfig(ctx context.Context, installation *PluginInstallation, raw []byte) (json.RawMessage, error) {
	if err := installation.Manifest.validateCapability(); err != nil || !installation.Manifest.protocolCompatible() {
		return nil, errors.New("内容插件能力声明或协议版本不兼容")
	}
	local, err := m.ensureLocalInstallation(ctx, installation)
	if err != nil {
		return nil, err
	}
	runtime, err := m.newRuntime(ctx, local)
	if err != nil {
		return nil, err
	}
	published := false
	defer func() {
		if !published {
			runtime.kill()
		}
	}()
	applyCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if strings.TrimSpace(installation.ConfigEncrypted) != "" {
		previous, err := m.decryptConfig(installation)
		if err != nil {
			return nil, err
		}
		if err := applySavedContentPluginConfig(applyCtx, runtime, previous); err != nil {
			return nil, err
		}
	}
	canonical, err := runtime.validateAndApplyNormalizedConfig(applyCtx, raw)
	if err != nil {
		return nil, err
	}
	encrypted, err := m.encryptor.Encrypt(string(canonical))
	if err != nil {
		return nil, errors.New("加密内容插件配置失败")
	}
	if err := m.repo.UpdateConfig(ctx, installation.ID, encrypted, installation.BinarySHA256); err != nil {
		return nil, err
	}
	latest, err := m.repo.GetByID(ctx, installation.ID)
	if err != nil {
		m.contentConfigStateUnavailable(installation.ID)
		return nil, err
	}
	if !samePluginPackage(local, latest) || latest.ConfigEncrypted != encrypted {
		m.contentConfigStateUnavailable(installation.ID)
		return nil, ErrPluginStateChanged
	}
	if !hasEnabledCapabilityBinding(latest.Bindings, PluginCapabilityContentProcessor) {
		m.mu.Lock()
		old := m.removeRuntimeLocked(installation.ID)
		m.mu.Unlock()
		if old != nil {
			go old.drain(10 * time.Second)
		}
		return canonical, nil
	}
	if err := validatePluginActivation(latest, PluginCapabilityContentProcessor, capabilityBindingRollout(latest.Bindings, PluginCapabilityContentProcessor)); err != nil {
		m.contentConfigStateUnavailable(installation.ID)
		return nil, err
	}
	runtime.installation = mergeLocalInstallation(local, latest)
	m.mu.Lock()
	m.publishRuntimeLocked(runtime.installation, runtime)
	published = true
	m.mu.Unlock()
	return canonical, nil
}

func applySavedContentPluginConfig(ctx context.Context, runtime *pluginRuntime, raw []byte) error {
	var saved any
	if json.Unmarshal(raw, &saved) != nil {
		return errors.New("内容插件配置无效，请重新保存配置")
	}
	if _, ok := saved.(map[string]any); !ok {
		return errors.New("内容插件配置根节点必须是对象")
	}
	canonical, err := json.Marshal(saved)
	if err != nil {
		return errors.New("内容插件配置无效，请重新保存配置")
	}
	normalized, err := runtime.validateAndApplyNormalizedConfig(ctx, canonical)
	if err != nil {
		return err
	}
	if !bytes.Equal(canonical, normalized) {
		return errors.New("内容插件配置需要先规范化保存后再启用")
	}
	return nil
}

func (m *PluginManager) contentConfigStateUnavailable(id int64) {
	if route := m.contentRoute.Load(); route != nil && route.pluginID == id {
		_ = m.markRuntimeUnavailable(route, "内容插件配置状态暂时无法确认")
	}
}
