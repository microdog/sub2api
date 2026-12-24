//go:build linux && amd64

// OrtApi table binding adapted from yetone/magpie internal/pii/guard/ort (MIT).
package guard

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

const ortLib = "libonnxruntime.so.1.32.0"

// OrtApi member indices from onnxruntime_c_api.h at v1.32.0. The table is
// append-only; the shared object and API version are both pinned.
const (
	ortErrorCode      = 1
	ortCreateEnv      = 4 // CreateEnvWithCustomLogger
	ortTelemetryOff   = 6
	ortCreateSession  = 7
	ortSessionArray   = 8
	ortOutputType     = 34
	ortTensorInfo     = 55
	ortElementType    = 60
	ortDimensionCount = 61
	ortDimensions     = 62
	ortFreeType       = 98
	ortRun            = 9
	ortOptions        = 10
	ortOptimize       = 23
	ortIntraThreads   = 24
	ortInterThreads   = 25
	ortTensor         = 49 // CreateTensorWithDataAsOrtValue
	ortMemory         = 69 // CreateCpuMemoryInfo
	ortFreeEnv        = 92
	ortFreeStatus     = 93
	ortFreeMemory     = 94
	ortFreeSession    = 95
	ortFreeValue      = 96
	ortFreeOpts       = 100
	ortConfig         = 130
	ortAppendCUDA     = 204 // SessionOptionsAppendExecutionProvider_CUDA_V2
	ortCUDAOptions    = 205
	ortFreeCUDA       = 208
	ortMembers        = ortFreeCUDA + 1
)

var ortCPUAssets = [...]asset{
	{ortLib, "4213d6d8c42ac4754865849cb139d31fc39127db6a326babf90bbc81a6eb52fc"},
}

var ortCUDAAssets = [...]asset{
	{ortLib, "36127776a276532a7b5c9470a603fdcf08afc7cd7db22b7d4622d52b815b751b"},
	{"libonnxruntime_providers_cuda.so", "2b43d6c403f711c13a9403f54bd6c9682fed5dd652ca411a1d9c2ae28e264426"},
	{"libonnxruntime_providers_shared.so", "556fcbdd79f47d11a4efd24d6927a2603848bd89e52d7fd8f05a6963b055f5c4"},
}

var ortDisableTelemetry = sync.OnceValue(func() error {
	// ORT can initialize telemetry during native environment construction,
	// before its API allows disabling events. Set its C environment first;
	// the separate Go subprocess environment is not needed here.
	setenv, err := purego.Dlsym(purego.RTLD_DEFAULT, "setenv")
	if err != nil {
		return err
	}
	key, value := cString("ORT_DISABLE_TELEMETRY"), cString("1")
	if code := int32(nativeCall(setenv, uintptr(unsafe.Pointer(&key[0])), uintptr(unsafe.Pointer(&value[0])), 1)); code != 0 {
		return errors.New("ONNX Runtime telemetry opt-out failed")
	}
	return nil
})

var ortLogCallback = sync.OnceValue(func() uintptr {
	// ORT and CUDA may include request-dependent data in native diagnostics.
	// Do not read the message or pass it on to application logs.
	return purego.NewCallback(func(_ uintptr, _ int32, _, _, _, _ uintptr) {})
})

var ortInputs = [...]uintptr{
	uintptr(unsafe.Pointer(unsafe.StringData("input_ids\x00"))),
	uintptr(unsafe.Pointer(unsafe.StringData("attention_mask\x00"))),
	uintptr(unsafe.Pointer(unsafe.StringData("token_type_ids\x00"))),
}
var ortOutputs = [...]uintptr{uintptr(unsafe.Pointer(unsafe.StringData("logits\x00")))}

type ortRunner struct {
	lib, env, session, memory uintptr
	api                       *[ortMembers]uintptr
	static                    bool
	pinned                    runtime.Pinner
	input                     [3][positions]int64
	output                    [positions * labelCount]float32
	values                    [4]uintptr // tensors refer to the pinned input/output buffers
	size                      int        // currently bound window length
	options                   uintptr    // retained only for lazy CUDA batch sessions
	modelDir                  string
	batch                     *ortBatch
}

func openORT(dir, modelPath string, threads int, cuda bool) (_ windowRunner, err error) {
	assets := ortCPUAssets[:]
	if cuda {
		assets = ortCUDAAssets[:]
	}
	if err := verifyAssets(dir, assets...); err != nil {
		return nil, err
	}
	if cuda {
		// Resolve driver/toolkit libraries by their sonames. The provider itself
		// must be opened by ORT after its shared provider host is initialized.
		for _, name := range [...]string{"libcuda.so.1", "libcudart.so.13", "libcublasLt.so.13", "libcublas.so.13", "libcurand.so.10", "libcudnn.so.9"} {
			dep, err := purego.Dlopen(name, purego.RTLD_NOW|purego.RTLD_LOCAL)
			if err != nil {
				return nil, fmt.Errorf("load CUDA dependency %s: %w", name, err)
			}
			defer func() {
				if err := purego.Dlclose(dep); err != nil {
					slog.Warn("unload CUDA dependency", "error", err)
				}
			}()
		}
	}
	if err := ortDisableTelemetry(); err != nil {
		return nil, fmt.Errorf("disable ONNX Runtime telemetry: %w", err)
	}
	h, err := purego.Dlopen(filepath.Join(dir, ortLib), purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, fmt.Errorf("load ONNX Runtime: %w", err)
	}
	r := &ortRunner{lib: h, static: cuda, modelDir: filepath.Dir(modelPath)}
	defer func() {
		if err != nil {
			r.close()
		}
	}()
	getBase, err := purego.Dlsym(h, "OrtGetApiBase")
	if err != nil {
		return nil, err
	}
	base := nativeCall(getBase)
	if base == 0 {
		return nil, errors.New("ONNX Runtime did not expose an API")
	}
	const apiVersion = 32
	api := nativeCall(*(*uintptr)(ptr(base)), apiVersion)
	if api == 0 {
		return nil, errors.New("ONNX Runtime API 32 is unavailable")
	}
	r.api = (*[ortMembers]uintptr)(ptr(api))
	logID := cString("privacy-mask/guard")
	const warning = 2 // ORT_LOGGING_LEVEL_WARNING
	if err := r.call("create environment", ortCreateEnv, ortLogCallback(), 0, warning,
		uintptr(unsafe.Pointer(&logID[0])), uintptr(unsafe.Pointer(&r.env))); err != nil {
		return nil, err
	}
	if err := r.call("disable telemetry", ortTelemetryOff, r.env); err != nil {
		return nil, err
	}
	var opts uintptr
	if err := r.call("create options", ortOptions, uintptr(unsafe.Pointer(&opts))); err != nil {
		return nil, err
	}
	defer func() {
		if r.options != opts {
			r.raw(ortFreeOpts, opts)
		}
	}()
	const optimizeAll = 99 // ORT_ENABLE_ALL; CPU kernels use ORT/MLAS runtime ISA dispatch.
	if err := r.call("optimize graph", ortOptimize, opts, optimizeAll); err != nil {
		return nil, err
	}
	if err := r.call("configure intra-operation threads", ortIntraThreads, opts, uintptr(threads)); err != nil {
		return nil, err
	}
	if err := r.call("configure inter-operation threads", ortInterThreads, opts, 1); err != nil {
		return nil, err
	}
	if err := r.config(opts, "session.intra_op.allow_spinning", "0"); err != nil {
		return nil, err
	}
	if cuda {
		var co uintptr
		if err := r.call("create CUDA options", ortCUDAOptions, uintptr(unsafe.Pointer(&co))); err != nil {
			return nil, err
		}
		defer r.raw(ortFreeCUDA, co)
		if err := r.call("select CUDA device (requires NVIDIA driver, CUDA 13 and cuDNN 9)", ortAppendCUDA, opts, co); err != nil {
			return nil, err
		}
		if err := r.config(opts, "session.disable_cpu_ep_fallback", "1"); err != nil {
			return nil, err
		}
	}
	path := cString(modelPath)
	if err := r.call("create model session", ortCreateSession, r.env, uintptr(unsafe.Pointer(&path[0])),
		opts, uintptr(unsafe.Pointer(&r.session))); err != nil {
		return nil, err
	}
	const arenaAllocator = 1 // OrtArenaAllocator, OrtMemTypeDefault (0).
	if err := r.call("create host memory descriptor", ortMemory, arenaAllocator, 0,
		uintptr(unsafe.Pointer(&r.memory))); err != nil {
		return nil, err
	}
	r.pinned.Pin(&r.input[0][0])
	r.pinned.Pin(&r.output[0])
	if cuda {
		r.options = opts
	}
	return r, nil
}

func (r *ortRunner) config(opts uintptr, key, value string) error {
	k, v := cString(key), cString(value)
	return r.call("set "+key, ortConfig, opts, uintptr(unsafe.Pointer(&k[0])), uintptr(unsafe.Pointer(&v[0])))
}

//go:uintptrescapes
func (r *ortRunner) raw(member int, args ...uintptr) uintptr {
	return nativeCall(r.api[member], args...)
}

//go:uintptrescapes
func (r *ortRunner) call(op string, member int, args ...uintptr) error {
	if status := nativeCall(r.api[member], args...); status != 0 {
		code := r.raw(ortErrorCode, status)
		r.raw(ortFreeStatus, status)
		return fmt.Errorf("ONNX Runtime %s failed (code %d)", op, uint32(code))
	}
	return nil
}

func (r *ortRunner) bind(size int) error {
	r.freeValues()
	inShape := [...]int64{1, int64(size)}
	outShape := [...]int64{1, int64(size), labelCount}
	const ortI64 = 7
	const ortF32 = 1
	for i := range r.input {
		if err := r.call("bind input tensor", ortTensor, r.memory, uintptr(unsafe.Pointer(&r.input[i][0])), uintptr(size*8),
			uintptr(unsafe.Pointer(&inShape[0])), 2, ortI64, uintptr(unsafe.Pointer(&r.values[i]))); err != nil {
			return err
		}
	}
	if err := r.call("bind output tensor", ortTensor, r.memory, uintptr(unsafe.Pointer(&r.output[0])), uintptr(size*labelCount*4),
		uintptr(unsafe.Pointer(&outShape[0])), 3, ortF32, uintptr(unsafe.Pointer(&r.values[3]))); err != nil {
		return err
	}
	r.size = size
	return nil
}

func (r *ortRunner) run(ids []int64) ([]float32, error) {
	if r.session == 0 {
		return nil, errors.New("ONNX Runtime runner is closed")
	}
	if err := validateWindow(ids); err != nil {
		return nil, err
	}
	size := len(ids)
	if r.static {
		size = positions
	}
	if r.size != size {
		if err := r.bind(size); err != nil {
			return nil, err
		}
	}
	prepareWindow(r.input[0][:size], r.input[1][:size], ids)
	if err := r.call("inference", ortRun, r.session, 0, uintptr(unsafe.Pointer(&ortInputs[0])),
		uintptr(unsafe.Pointer(&r.values[0])), 3, uintptr(unsafe.Pointer(&ortOutputs[0])), 1,
		uintptr(unsafe.Pointer(&r.values[3]))); err != nil {
		return nil, err
	}
	return r.output[:len(ids)*labelCount], nil
}

func (r *ortRunner) freeValues() {
	for i, v := range r.values {
		if v != 0 {
			r.raw(ortFreeValue, v)
			r.values[i] = 0
		}
	}
	r.size = 0
}

func (r *ortRunner) close() {
	if r.batch != nil {
		r.batch.close(r)
		r.batch = nil
	}
	r.freeValues()
	r.pinned.Unpin()
	if r.memory != 0 {
		r.raw(ortFreeMemory, r.memory)
		r.memory = 0
	}
	if r.session != 0 {
		r.raw(ortFreeSession, r.session)
		r.session = 0
	}
	if r.options != 0 {
		r.raw(ortFreeOpts, r.options)
		r.options = 0
	}
	if r.env != 0 {
		r.raw(ortFreeEnv, r.env)
		r.env = 0
	}
	if r.lib != 0 {
		_ = purego.Dlclose(r.lib)
		r.lib = 0
	}
}
