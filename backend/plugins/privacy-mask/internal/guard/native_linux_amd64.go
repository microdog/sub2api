//go:build linux && amd64

package guard

import (
	"path/filepath"
	"unsafe"

	"github.com/ebitengine/purego"
)

func openNative(dir, device string, threads int) (windowRunner, error) {
	if device == "cpu" {
		if err := verifyAssets(dir, cpuModel[:]...); err != nil {
			return nil, err
		}
		return openORT(filepath.Join(dir, device), filepath.Join(dir, cpuModel[0].name), threads, false)
	}
	if err := verifyAssets(dir, gpuModel); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, gpuModel.name)
	if device == "intel" {
		return openVINO(filepath.Join(dir, device), path, threads)
	}
	return openORT(filepath.Join(dir, device), path, threads, true)
}

//go:uintptrescapes
func nativeCall(fn uintptr, args ...uintptr) uintptr {
	r, _, _ := purego.SyscallN(fn, args...)
	return r
}

// ptr is for addresses owned by native code, not for recovering Go pointers.
func ptr(a uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&a)) }

func cString(s string) []byte { return append([]byte(s), 0) }

func readCString(p uintptr) string {
	if p == 0 {
		return ""
	}
	base := ptr(p)
	n := 0
	for *(*byte)(unsafe.Add(base, n)) != 0 {
		n++
	}
	return string(unsafe.Slice((*byte)(base), n))
}
