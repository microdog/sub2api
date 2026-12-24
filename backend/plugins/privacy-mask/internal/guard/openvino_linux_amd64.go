//go:build linux && amd64

package guard

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"github.com/ebitengine/purego"
)

const ovLib = "libopenvino_c.so.2620"

var ovAssets = [...]asset{
	{ovLib, "bdac061c512507554b05b2b91c2b62fa1697a3956c3b09512b701c6c3fdb6da9"},
	{"libopenvino.so.2620", "0255fb5023afb8a42048bf11cb65a36116e00427cb2b88f296ab857e626e451f"},
	{"libopenvino_intel_gpu_plugin.so", "0b53e927a86d9b9882491f795211630ca5d9b286a4c298652dd3042278705831"},
	{"libopenvino_onnx_frontend.so.2620", "0e696e01aa9ecde4dfed0da218edc82e63712bda1bbee09a00f826bdbb61b804"},
	{"libtbb.so.12", "6781dc6aa8b2ca237d0164258e70266a44667756c02a9a039782ec1d1a67b653"},
}

// OpenVINO 2026.2 C API, from openvino/c/{ov_core,ov_tensor,
// ov_infer_request,ov_compiled_model,ov_shape}.h.
const (
	ovCoreCreate = iota
	ovCoreFree
	ovDeviceProperty
	ovModelCompile
	ovModelFree
	ovModelProperty
	ovRequestCreate
	ovRequestFree
	ovRequestTensor
	ovRequestInfer
	ovTensorFree
	ovTensorType
	ovTensorShape
	ovTensorData
	ovShapeFree
	ovFree
	ovReadMemory
	ovCompileMemory
	ovReadModelFree
)

var ovSymbols = [...]string{
	ovCoreCreate:     "ov_core_create",
	ovCoreFree:       "ov_core_free",
	ovDeviceProperty: "ov_core_get_property",
	ovModelCompile:   "ov_core_compile_model_from_file",
	ovModelFree:      "ov_compiled_model_free",
	ovModelProperty:  "ov_compiled_model_get_property",
	ovRequestCreate:  "ov_compiled_model_create_infer_request",
	ovRequestFree:    "ov_infer_request_free",
	ovRequestTensor:  "ov_infer_request_get_tensor",
	ovRequestInfer:   "ov_infer_request_infer",
	ovTensorFree:     "ov_tensor_free",
	ovTensorType:     "ov_tensor_get_element_type",
	ovTensorShape:    "ov_tensor_get_shape",
	ovTensorData:     "ov_tensor_data",
	ovShapeFree:      "ov_shape_free",
	ovFree:           "ov_free",
	ovReadMemory:     "ov_core_read_model_from_memory_buffer",
	ovCompileMemory:  "ov_core_compile_model",
	ovReadModelFree:  "ov_model_free",
}

type ovRunner struct {
	lib, core, model, request uintptr
	api                       [len(ovSymbols)]uintptr
	tensors                   [4]uintptr
	ids, mask                 []int64 // memory owned by the request's tensors
	output                    []float32
	modelDir                  string
	threads                   int
	batch                     *ovRunner
	rows                      [guardBatchRows][]float32
}

type ovShape struct {
	rank int64
	dims uintptr
}

func openVINO(dir, modelPath string, threads int) (_ windowRunner, err error) {
	if err := verifyAssets(dir, ovAssets[:]...); err != nil {
		return nil, err
	}
	// The OpenVINO Intel GPU plugin uses OpenCL, not the host Vulkan ICD.
	plugin, err := purego.Dlopen(filepath.Join(dir, "libopenvino_intel_gpu_plugin.so"), purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, fmt.Errorf("load OpenVINO GPU plugin: %w", err)
	}
	defer func() {
		if err := purego.Dlclose(plugin); err != nil {
			slog.Warn("unload OpenVINO GPU plugin", "error", err)
		}
	}()
	lib, err := purego.Dlopen(filepath.Join(dir, ovLib), purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, fmt.Errorf("load OpenVINO: %w", err)
	}
	r := &ovRunner{lib: lib, modelDir: filepath.Dir(modelPath), threads: threads}
	defer func() {
		if err != nil {
			r.close()
		}
	}()
	for i, name := range ovSymbols {
		r.api[i], err = purego.Dlsym(lib, name)
		if err != nil {
			return nil, err
		}
	}
	if err := r.call("create core", ovCoreCreate, uintptr(unsafe.Pointer(&r.core))); err != nil {
		return nil, err
	}
	// OpenVINO assigns GPU.0 to the integrated Intel GPU when present. Reject
	// a discrete-only installation, rather than selecting another device.
	gpu := cString("GPU.0")
	deviceType := cString("DEVICE_TYPE")
	var p uintptr
	if err := r.call("query Intel iGPU (requires Intel OpenCL ICD and render-device access)", ovDeviceProperty,
		r.core, uintptr(unsafe.Pointer(&gpu[0])), uintptr(unsafe.Pointer(&deviceType[0])), uintptr(unsafe.Pointer(&p))); err != nil {
		return nil, err
	}
	kind := readCString(p)
	r.raw(ovFree, p)
	if kind != "integrated" {
		return nil, errors.New("OpenVINO GPU.0 is not an Intel integrated GPU")
	}
	path := cString(modelPath)
	compileThreads, nThreads := cString("COMPILATION_NUM_THREADS"), cString(strconv.Itoa(threads))
	streams, one := cString("NUM_STREAMS"), cString("1")
	mode, accuracy := cString("EXECUTION_MODE_HINT"), cString("ACCURACY")
	// Compile on GPU.0 directly, never via AUTO or HETERO. ACCURACY keeps
	// the publisher's explicit FP32 operations (e.g. LayerNorm) in FP32.
	if err := r.call("compile model on Intel iGPU", ovModelCompile, r.core, uintptr(unsafe.Pointer(&path[0])),
		uintptr(unsafe.Pointer(&gpu[0])), 6, uintptr(unsafe.Pointer(&r.model)),
		uintptr(unsafe.Pointer(&compileThreads[0])), uintptr(unsafe.Pointer(&nThreads[0])),
		uintptr(unsafe.Pointer(&streams[0])), uintptr(unsafe.Pointer(&one[0])),
		uintptr(unsafe.Pointer(&mode[0])), uintptr(unsafe.Pointer(&accuracy[0]))); err != nil {
		return nil, err
	}
	if err := r.verifyDevice(); err != nil {
		return nil, err
	}
	if err := r.bindTensors(1); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *ovRunner) verifyDevice() error {
	key := cString("EXECUTION_DEVICES")
	var p uintptr
	if err := r.call("verify execution device", ovModelProperty, r.model,
		uintptr(unsafe.Pointer(&key[0])), uintptr(unsafe.Pointer(&p))); err != nil {
		return err
	}
	active := strings.Trim(readCString(p), ` []"`)
	r.raw(ovFree, p)
	if active != "GPU.0" && active != "GPU" {
		return errors.New("OpenVINO did not assign the model exclusively to the Intel iGPU")
	}
	return nil
}

func (r *ovRunner) bindTensors(rows int) error {
	if err := r.call("create inference request", ovRequestCreate, r.model, uintptr(unsafe.Pointer(&r.request))); err != nil {
		return err
	}
	var p uintptr
	const ovI64, ovF32 = 10, 4
	for i, name := range [...]string{"input_ids", "attention_mask", "token_type_ids", "logits"} {
		nm := cString(name)
		if err := r.call("get "+name+" tensor", ovRequestTensor, r.request,
			uintptr(unsafe.Pointer(&nm[0])), uintptr(unsafe.Pointer(&r.tensors[i]))); err != nil {
			return err
		}
		if i < 3 {
			if err := r.checkTensor(r.tensors[i], ovI64, int64(rows), positions); err != nil {
				return err
			}
		} else if err := r.checkTensor(r.tensors[i], ovF32, int64(rows), positions, labelCount); err != nil {
			return err
		}
		if err := r.call("map tensor", ovTensorData, r.tensors[i], uintptr(unsafe.Pointer(&p))); err != nil {
			return err
		}
		switch i {
		case 0:
			r.ids = unsafe.Slice((*int64)(ptr(p)), rows*positions)
		case 1:
			r.mask = unsafe.Slice((*int64)(ptr(p)), rows*positions)
		case 2:
			clear(unsafe.Slice((*int64)(ptr(p)), rows*positions))
		case 3:
			r.output = unsafe.Slice((*float32)(ptr(p)), rows*positions*labelCount)
		}
	}
	return nil
}

func (r *ovRunner) checkTensor(tensor uintptr, want int32, dims ...int64) error {
	var kind int32
	if err := r.call("get tensor element type", ovTensorType, tensor, uintptr(unsafe.Pointer(&kind))); err != nil {
		return err
	}
	var shape ovShape
	if err := r.call("get tensor shape", ovTensorShape, tensor, uintptr(unsafe.Pointer(&shape))); err != nil {
		return err
	}
	defer r.raw(ovShapeFree, uintptr(unsafe.Pointer(&shape)))
	if kind != want || shape.rank != int64(len(dims)) {
		return errors.New("OpenVINO model tensor has unexpected type or rank")
	}
	for i, d := range unsafe.Slice((*int64)(ptr(shape.dims)), len(dims)) {
		if d != dims[i] {
			return errors.New("OpenVINO model tensor has unexpected shape")
		}
	}
	return nil
}

//go:uintptrescapes
func (r *ovRunner) raw(member int, args ...uintptr) uintptr {
	return nativeCall(r.api[member], args...)
}

//go:uintptrescapes
func (r *ovRunner) call(op string, member int, args ...uintptr) error {
	if code := int32(nativeCall(r.api[member], args...)); code != 0 {
		return fmt.Errorf("OpenVINO %s failed (code %d)", op, code)
	}
	return nil
}

func (r *ovRunner) run(ids []int64) ([]float32, error) {
	if r.request == 0 {
		return nil, errors.New("OpenVINO runner is closed")
	}
	if err := validateWindow(ids); err != nil {
		return nil, err
	}
	prepareWindow(r.ids, r.mask, ids)
	if err := r.call("inference", ovRequestInfer, r.request); err != nil {
		return nil, err
	}
	return r.output[:len(ids)*labelCount], nil
}

func (r *ovRunner) runBatch(rows [][]int64) ([][]float32, error) {
	if r.request == 0 {
		return nil, errors.New("OpenVINO runner is closed")
	}
	if _, err := batchWidth(rows); err != nil {
		return nil, err
	}
	if r.batch == nil {
		if err := r.openBatch(); err != nil {
			return nil, err
		}
	}
	b := r.batch
	prepareBatch(b.ids, b.mask, rows, positions, guardBatchRows)
	if err := b.call("batch inference", ovRequestInfer, b.request); err != nil {
		return nil, err
	}
	for i, row := range rows {
		start := i * positions * labelCount
		end := start + len(row)*labelCount
		b.rows[i] = b.output[start:end:end]
	}
	return b.rows[:len(rows)], nil
}

func (r *ovRunner) openBatch() (err error) {
	graph, err := loadBatchGraph(r.modelDir)
	if err != nil {
		return err
	}
	var model uintptr
	if err := r.call("read packed model from memory", ovReadMemory, r.core,
		uintptr(unsafe.Pointer(&graph[0])), uintptr(len(graph)), 0, uintptr(unsafe.Pointer(&model))); err != nil {
		return err
	}
	defer r.raw(ovReadModelFree, model)
	defer runtime.KeepAlive(graph)
	b := &ovRunner{api: r.api}
	defer func() {
		if err != nil {
			b.close()
		}
	}()
	gpu := cString("GPU.0")
	compileThreads, nThreads := cString("COMPILATION_NUM_THREADS"), cString(strconv.Itoa(r.threads))
	streams, one := cString("NUM_STREAMS"), cString("1")
	mode, accuracy := cString("EXECUTION_MODE_HINT"), cString("ACCURACY")
	if err := r.call("compile packed model on Intel iGPU", ovCompileMemory, r.core, model,
		uintptr(unsafe.Pointer(&gpu[0])), 6, uintptr(unsafe.Pointer(&b.model)),
		uintptr(unsafe.Pointer(&compileThreads[0])), uintptr(unsafe.Pointer(&nThreads[0])),
		uintptr(unsafe.Pointer(&streams[0])), uintptr(unsafe.Pointer(&one[0])),
		uintptr(unsafe.Pointer(&mode[0])), uintptr(unsafe.Pointer(&accuracy[0]))); err != nil {
		return err
	}
	if err := b.verifyDevice(); err != nil {
		return err
	}
	if err := b.bindTensors(guardBatchRows); err != nil {
		return err
	}
	r.batch = b
	return nil
}

func (r *ovRunner) close() {
	if r.batch != nil {
		r.batch.close()
		r.batch = nil
	}
	for i, tensor := range r.tensors {
		if tensor != 0 {
			r.raw(ovTensorFree, tensor)
			r.tensors[i] = 0
		}
	}
	if r.request != 0 {
		r.raw(ovRequestFree, r.request)
		r.request = 0
	}
	if r.model != 0 {
		r.raw(ovModelFree, r.model)
		r.model = 0
	}
	if r.core != 0 {
		r.raw(ovCoreFree, r.core)
		r.core = 0
	}
	if r.lib != 0 {
		_ = purego.Dlclose(r.lib)
		r.lib = 0
	}
	r.ids, r.mask, r.output = nil, nil, nil
	clear(r.rows[:])
}
