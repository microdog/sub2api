package service

import (
	"bytes"
	"context"
	"errors"
	"os"
	"time"
	"unicode/utf8"

	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	ContentPreviewConfigMaxBytes = 256 * 1024
	ContentPreviewTextMaxBytes   = 16 * 1024
	ContentPreviewBodyMaxBytes   = 512 * 1024
	ContentPreviewTimeout        = 45 * time.Second
	contentPreviewOutputMaxBytes = 256 * 1024
	contentPreviewMaxHits        = 128
	contentPreviewMaxCount       = 16384
	contentPreviewRPCMaxBytes    = 512 * 1024
)

var (
	ErrContentPreviewUnsupported = errors.New("当前插件版本不支持内容预览，请升级插件")
	errContentPreviewConfig      = errors.New("预览配置必须是不超过 256 KiB 的 JSON 对象")
)

// Preview evaluates a draft in a private, cancellation-bound process without
// applying configuration, offering host services, or publishing a runtime.
func (m *PluginManager) Preview(ctx context.Context, id int64, configJSON []byte, text string, allowExternal bool) (_ *pluginv1.ContentPreviewResponse, err error) {
	canonical, err := canonicalContentPreviewRequest(configJSON, text)
	if err != nil {
		return nil, err
	}
	if !m.previewMu.TryLock() {
		return nil, errors.New("内容预览正在进行，请稍后重试")
	}
	defer m.previewMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, ContentPreviewTimeout)
	defer cancel()
	defer func() {
		if err != nil && !errors.Is(err, ErrContentPreviewUnsupported) {
			if ctx.Err() != nil {
				err = errors.New("内容预览已取消或超时")
			} else {
				err = errors.New("内容预览失败，请检查配置或重试")
			}
		}
	}()
	installation, err := m.repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := validateContentPreviewInstallation(installation, id, m.hostInfo); err != nil {
		return nil, err
	}
	local, err := m.ensureLocalInstallation(ctx, installation)
	if err != nil {
		return nil, err
	}
	latest, err := m.repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := validateContentPreviewInstallation(latest, id, m.hostInfo); err != nil {
		return nil, err
	}
	if !samePluginPackage(local, latest) {
		return nil, ErrPluginStateChanged
	}
	socketDir, err := os.MkdirTemp("", "s2-preview-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(socketDir) }()
	startTimeout := 15 * time.Second
	if m.cfg != nil && m.cfg.Plugins.StartTimeoutSeconds > 0 {
		startTimeout = time.Duration(m.cfg.Plugins.StartTimeoutSeconds) * time.Second
	}
	deadline, _ := ctx.Deadline()
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, context.DeadlineExceeded
	}
	if startTimeout > remaining {
		startTimeout = remaining
	}
	runtime, err := startPluginRuntimeWithProcessContext(ctx, ctx, local, startTimeout, socketDir, nil)
	if err != nil {
		return nil, err
	}
	defer runtime.kill()
	return runtime.preview(ctx, canonical, text, allowExternal)
}

func validateContentPreviewInstallation(installation *PluginInstallation, id int64, host PluginHostInfo) error {
	if installation == nil || installation.ID != id || installation.PluginKey != installation.Manifest.ID ||
		installation.Version != installation.Manifest.Version ||
		validatePluginBinding(installation, PluginCapabilityContentProcessor) != nil ||
		!EvaluatePluginCompatibility(installation.Manifest, host).Compatible {
		return errors.New("该插件不支持内容预览")
	}
	return nil
}

func canonicalContentPreviewRequest(configJSON []byte, text string) ([]byte, error) {
	if len(configJSON) == 0 || len(configJSON) > ContentPreviewConfigMaxBytes || !utf8.Valid(configJSON) {
		return nil, errContentPreviewConfig
	}
	if len(text) == 0 || len(text) > ContentPreviewTextMaxBytes || !utf8.ValidString(text) {
		return nil, errors.New("预览文本必须是非空且不超过 16 KiB 的 UTF-8 文本")
	}
	draft, err := DecodePluginConfig(bytes.NewReader(configJSON))
	if err != nil {
		return nil, errContentPreviewConfig
	}
	canonical, err := canonicalPluginConfig(draft)
	if err != nil || len(canonical) > ContentPreviewConfigMaxBytes {
		return nil, errContentPreviewConfig
	}
	return canonical, nil
}

func (r *pluginRuntime) preview(ctx context.Context, configJSON []byte, text string, allowExternal bool) (*pluginv1.ContentPreviewResponse, error) {
	if r == nil || r.content == nil {
		return nil, ErrContentPreviewUnsupported
	}
	result, err := r.content.Preview(ctx, &pluginv1.ContentPreviewRequest{
		ConfigJson: configJSON, Text: text, AllowExternal: allowExternal,
	}, grpc.MaxCallRecvMsgSize(contentPreviewRPCMaxBytes), grpc.MaxCallSendMsgSize(contentPreviewRPCMaxBytes))
	if status.Code(err) == codes.Unimplemented {
		return nil, ErrContentPreviewUnsupported
	}
	if err != nil {
		return nil, errors.New("内容预览失败，请检查配置或重试")
	}
	if err := validateContentPreviewResponse(result); err != nil {
		return nil, err
	}
	if result.Blocked {
		result.Text = ""
	}
	if result.Hits == nil {
		result.Hits = []*pluginv1.ContentHit{}
	}
	return result, nil
}

func validateContentPreviewResponse(result *pluginv1.ContentPreviewResponse) error {
	invalid := errors.New("内容插件返回了无效的预览结果")
	if result == nil || len(result.Text) > contentPreviewOutputMaxBytes || !utf8.ValidString(result.Text) || len(result.Hits) > contentPreviewMaxHits {
		return invalid
	}
	for _, hit := range result.Hits {
		if hit == nil || !contentPreviewLabelValid(hit.Kind) || !contentPreviewLabelValid(hit.Action) || hit.Count < 1 || hit.Count > contentPreviewMaxCount {
			return invalid
		}
	}
	return nil
}

func contentPreviewLabelValid(label string) bool {
	if len(label) == 0 || len(label) > 64 || label[0] < 'a' || label[0] > 'z' {
		return false
	}
	for _, char := range label {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' && char != '-' && char != '.' {
			return false
		}
	}
	return true
}
