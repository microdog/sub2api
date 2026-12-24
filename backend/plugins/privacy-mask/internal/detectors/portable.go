//go:build !linux || !amd64 || privacy_portable

package detectors

import (
	"errors"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

// The portable plugin does not link a glibc loader. External inference uses
// the same policy engine and HTTPS transport as the native build.
const NativeSupported = false

func openNative(_, _, _ string, _ int) (inference.Model, error) {
	return nil, errors.New("internal inference requires a native Linux amd64 build")
}
