//go:build linux && amd64

package guard

import (
	"errors"
	"runtime"
	"unsafe"
)

func validateWindow(ids []int64) error {
	if len(ids) < 2 || len(ids) > positions || ids[0] != 0 || ids[len(ids)-1] != 2 {
		return errors.New("guard native input must include BOS/EOS and contain 2..512 tokens")
	}
	return nil
}

func batchWidth(rows [][]int64) (int, error) {
	if len(rows) < 2 || len(rows) > guardBatchRows {
		return 0, errors.New("guard native batch requires 2..4 independent rows")
	}
	width := 0
	for _, row := range rows {
		if err := validateWindow(row); err != nil {
			return 0, err
		}
		width = max(width, len(row))
	}
	return width, nil
}

func prepareBatch(ids, mask []int64, rows [][]int64, width, count int) {
	for i := range count {
		row := []int64{0, 2}
		if i < len(rows) {
			row = rows[i]
		}
		prepareWindow(ids[i*width:(i+1)*width], mask[i*width:(i+1)*width], row)
	}
}

type ortBatch struct {
	session uintptr
	pinned  runtime.Pinner
	input   [3][guardBatchRows * positions]int64
	output  [guardBatchRows * positions * labelCount]float32
	values  [4]uintptr
	rows    [guardBatchRows][]float32
	width   int
	count   int
}

func (r *ortRunner) runBatch(rows [][]int64) ([][]float32, error) {
	if r.session == 0 {
		return nil, errors.New("ONNX Runtime runner is closed")
	}
	width, err := batchWidth(rows)
	if err != nil {
		return nil, err
	}
	count := len(rows)
	if r.static {
		width, count = positions, guardBatchRows
	}
	if r.batch == nil {
		if err := r.openBatch(); err != nil {
			return nil, err
		}
	}
	b := r.batch
	if b.width != width || b.count != count {
		if err := b.bind(r, width, count); err != nil {
			return nil, err
		}
	}
	prepareBatch(b.input[0][:count*width], b.input[1][:count*width], rows, width, count)
	if err := r.call("batch inference", ortRun, b.session, 0, uintptr(unsafe.Pointer(&ortInputs[0])),
		uintptr(unsafe.Pointer(&b.values[0])), 3, uintptr(unsafe.Pointer(&ortOutputs[0])), 1,
		uintptr(unsafe.Pointer(&b.values[3]))); err != nil {
		return nil, err
	}
	for i, row := range rows {
		start := i * width * labelCount
		end := start + len(row)*labelCount
		b.rows[i] = b.output[start:end:end]
	}
	return b.rows[:len(rows)], nil
}

func (r *ortRunner) openBatch() (err error) {
	b := &ortBatch{}
	defer func() {
		if err != nil {
			b.close(r)
		}
	}()
	if r.static {
		graph, err := loadBatchGraph(r.modelDir)
		if err != nil {
			return err
		}
		if err := r.call("create packed CUDA session", ortSessionArray, r.env,
			uintptr(unsafe.Pointer(&graph[0])), uintptr(len(graph)), r.options,
			uintptr(unsafe.Pointer(&b.session))); err != nil {
			return err
		}
		runtime.KeepAlive(graph)
	} else {
		b.session = r.session
	}
	if err := r.checkBatchOutput(b.session); err != nil {
		return err
	}
	b.pinned.Pin(&b.input[0][0])
	b.pinned.Pin(&b.output[0])
	r.batch = b
	return nil
}

func (r *ortRunner) checkBatchOutput(session uintptr) error {
	var typ, info uintptr
	if err := r.call("get batch output type", ortOutputType, session, 0, uintptr(unsafe.Pointer(&typ))); err != nil {
		return err
	}
	defer r.raw(ortFreeType, typ)
	if err := r.call("get batch tensor type", ortTensorInfo, typ, uintptr(unsafe.Pointer(&info))); err != nil {
		return err
	}
	var kind int32
	var rank uintptr
	if err := r.call("get batch element type", ortElementType, info, uintptr(unsafe.Pointer(&kind))); err != nil {
		return err
	}
	if err := r.call("get batch output rank", ortDimensionCount, info, uintptr(unsafe.Pointer(&rank))); err != nil {
		return err
	}
	if kind != 1 || rank != 3 {
		return errors.New("ONNX Runtime batch output has unexpected type or rank")
	}
	var dims [3]int64
	if err := r.call("get batch output shape", ortDimensions, info, uintptr(unsafe.Pointer(&dims[0])), 3); err != nil {
		return err
	}
	if dims[2] != labelCount || (r.static && dims != [3]int64{guardBatchRows, positions, labelCount}) ||
		(!r.static && (dims[0] >= 0 || dims[1] >= 0)) {
		return errors.New("ONNX Runtime batch output has unexpected dimensions")
	}
	return nil
}

func (b *ortBatch) bind(r *ortRunner, width, count int) error {
	b.freeValues(r)
	inShape := [...]int64{int64(count), int64(width)}
	outShape := [...]int64{int64(count), int64(width), labelCount}
	for i := range b.input {
		if err := r.call("bind batch input", ortTensor, r.memory, uintptr(unsafe.Pointer(&b.input[i][0])), uintptr(count*width*8),
			uintptr(unsafe.Pointer(&inShape[0])), 2, 7, uintptr(unsafe.Pointer(&b.values[i]))); err != nil {
			return err
		}
	}
	if err := r.call("bind batch output", ortTensor, r.memory, uintptr(unsafe.Pointer(&b.output[0])), uintptr(count*width*labelCount*4),
		uintptr(unsafe.Pointer(&outShape[0])), 3, 1, uintptr(unsafe.Pointer(&b.values[3]))); err != nil {
		return err
	}
	b.width, b.count = width, count
	return nil
}

func (b *ortBatch) freeValues(r *ortRunner) {
	for i, value := range b.values {
		if value != 0 {
			r.raw(ortFreeValue, value)
			b.values[i] = 0
		}
	}
	b.width, b.count = 0, 0
}

func (b *ortBatch) close(r *ortRunner) {
	b.freeValues(r)
	b.pinned.Unpin()
	if b.session != 0 && b.session != r.session {
		r.raw(ortFreeSession, b.session)
	}
	b.session = 0
}
