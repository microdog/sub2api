//go:build linux && amd64

package filter

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unicode/utf8"
	"unsafe"

	"github.com/Wei-Shaw/sub2api/internal/pkg/detectioncache"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
	"github.com/ebitengine/purego"
)

const abiVersion = 2

// Open loads the pinned native runtime from root/filter, with no helper
// process or implicit device fallback. Native backend libraries are loaded
// only from that installation's trusted filter/lib directory.
func Open(root, device string, threads int) (inference.Model, error) {
	if device != "cpu" && device != "nvidia" && device != "intel" {
		return nil, fmt.Errorf("unsupported privacy-filter device %q", device)
	}
	if threads < 0 {
		return nil, errors.New("privacy-filter thread count cannot be negative")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, errors.New("invalid privacy-filter root")
	}
	libraryPath := filepath.Join(root, "filter", "lib", "libprivacy-filter.so")
	modelPath := filepath.Join(root, "filter", "privacy-filter-q8.gguf")
	if strings.IndexByte(root, 0) >= 0 {
		return nil, errors.New("invalid privacy-filter root")
	}

	lib, err := purego.Dlopen(libraryPath, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, fmt.Errorf("open privacy-filter native library: %w", err)
	}
	m := &model{lib: lib}
	fail := func(err error) (inference.Model, error) {
		_ = purego.Dlclose(lib)
		return nil, err
	}
	if err := m.register(); err != nil {
		return fail(err)
	}
	if got := m.abi(); got != abiVersion {
		return fail(fmt.Errorf("privacy-filter ABI mismatch: got %d, want %d", got, abiVersion))
	}
	backendDir := filepath.Join(root, "filter", "lib")
	nativeInitMu.Lock()
	if nativeInitDir != "" && nativeInitDir != backendDir {
		nativeInitMu.Unlock()
		return fail(errors.New("privacy-filter native backends already loaded from another install root"))
	}
	if m.setBackendDir(backendDir) == 0 {
		nativeInitMu.Unlock()
		return fail(errors.New("privacy-filter native backend path is already fixed"))
	}
	nativeInitDir = backendDir
	ctx := m.load(modelPath, device, int32(threads))
	nativeInitMu.Unlock()
	runtime.KeepAlive(root)
	if ctx == 0 {
		return fail(errors.New("privacy-filter model failed to load"))
	}
	m.ctx = ctx
	if message := m.lastError(ctx); message != "" {
		m.closeNative()
		return nil, fmt.Errorf("load privacy-filter model: %s", message)
	}
	if device != "cpu" && (m.deviceVendor(ctx) != device || m.deviceID(ctx) == "") {
		m.closeNative()
		return nil, errors.New("privacy-filter selected an unverified physical device")
	}
	m.labels = int(m.labelCount(ctx))
	if m.labels <= 0 || m.labels > 1024 {
		m.closeNative()
		return nil, errors.New("privacy-filter returned an invalid label count")
	}
	m.plans = make(map[*filterPlan]struct{})
	return m, nil
}

var nativeInitMu sync.Mutex
var nativeInitDir string

type model struct {
	mu            sync.Mutex
	lib           uintptr
	ctx           uintptr
	closed        bool
	cache         *detectioncache.Cache[[]float32]
	plans         map[*filterPlan]struct{}
	labels        int
	abi           func() int32
	setBackendDir func(string) int32
	load          func(string, string, int32) uintptr
	free          func(uintptr)
	lastError     func(uintptr) string
	deviceVendor  func(uintptr) string
	deviceID      func(uintptr) string
	entityLabel   func(*nativeEntity) string
	freeEntities  func(*nativeEntity, uintptr)
	prepareField  func(uintptr, unsafe.Pointer, uintptr) uintptr
	freeField     func(uintptr)
	windowCount   func(uintptr) int32
	fieldWindow   func(uintptr, int32, *nativeWindow) int32
	forward       func(uintptr, *nativeWindowInput, uintptr, **float32, *uintptr) int32
	accept        func(uintptr, uintptr, int32, *float32, uintptr) int32
	decode        func(uintptr, uintptr, unsafe.Pointer, uintptr, **nativeEntity, *uintptr) int32
	labelCount    func(uintptr) int32
	freeBuffer    func(unsafe.Pointer)
}

func (m *model) register() error {
	bind := func(name string, fn any) error {
		address, err := purego.Dlsym(m.lib, name)
		if err != nil {
			return fmt.Errorf("privacy-filter ABI symbol %s: %w", name, err)
		}
		purego.RegisterFunc(fn, address)
		return nil
	}
	for _, symbol := range []struct {
		name string
		fn   any
	}{
		{"pf_abi_version", &m.abi},
		{"pf_backend_set_dir", &m.setBackendDir},
		{"pf_load", &m.load},
		{"pf_free", &m.free},
		{"pf_last_error", &m.lastError},
		{"pf_device_vendor", &m.deviceVendor},
		{"pf_device_id", &m.deviceID},
		{"pf_entity_label", &m.entityLabel},
		{"pf_entities_free", &m.freeEntities},
		{"pf_field_prepare", &m.prepareField},
		{"pf_field_free", &m.freeField},
		{"pf_field_window_count", &m.windowCount},
		{"pf_field_window", &m.fieldWindow},
		{"pf_forward_windows", &m.forward},
		{"pf_field_accept", &m.accept},
		{"pf_field_decode", &m.decode},
		{"pf_label_count", &m.labelCount},
		{"pf_buf_free", &m.freeBuffer},
	} {
		if err := bind(symbol.name, symbol.fn); err != nil {
			return err
		}
	}
	return nil
}

type nativeEntity struct {
	start int32
	end   int32
	score float32
	_     uint32
	label uintptr
}

func (m *model) Detect(ctx context.Context, text string) ([]inference.Span, error) {
	return inference.DetectOne(ctx, m, text)
}

func (m *model) copyEntities(text string, entities *nativeEntity, count uintptr) ([]inference.Span, error) {
	if entities != nil {
		defer m.freeEntities(entities, count)
	}
	if count > uintptr(inference.MaxSpans) || (count > 0 && entities == nil) {
		return nil, errors.New("privacy-filter returned an invalid entity buffer")
	}
	items := unsafe.Slice(entities, int(count))
	spans := make([]inference.Span, len(items))
	for i := range items {
		item := &items[i]
		if item.start < 0 || item.end <= item.start || int(item.end) > len(text) || item.label == 0 || !utf8.ValidString(text[item.start:item.end]) || math.IsNaN(float64(item.score)) || item.score < 0 || item.score > 1 {
			return nil, errors.New("privacy-filter returned an invalid entity span")
		}
		spans[i] = inference.Span{Start: int(item.start), End: int(item.end), Label: strings.Clone(m.entityLabel(item)), Score: float64(item.score)}
		if spans[i].Label == "" {
			return nil, errors.New("privacy-filter returned an empty entity label")
		}
	}
	return spans, nil
}

func (m *model) closeNative() {
	for plan := range m.plans {
		plan.release()
	}
	m.cache = nil
	if m.ctx != 0 {
		m.free(m.ctx)
		m.ctx = 0
	}
	if m.lib != 0 {
		_ = purego.Dlclose(m.lib)
		m.lib = 0
	}
	m.closed = true
}

func (m *model) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closeNative()
	}
}
