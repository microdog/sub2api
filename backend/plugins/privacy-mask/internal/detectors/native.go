//go:build linux && amd64 && !privacy_portable

package detectors

import (
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/filter"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/guard"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

const NativeSupported = true

func openNative(name, root, device string, threads int) (inference.Model, error) {
	if name == inference.Guard {
		return guard.Open(root, device, threads)
	}
	return filter.Open(root, device, threads)
}
