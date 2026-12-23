//go:build !linux || !amd64

package guard

import "errors"

func openNative(string, string, int) (windowRunner, error) {
	return nil, errors.New("guard: native runtime requires Linux amd64")
}
