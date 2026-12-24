//go:build linux && amd64

package guard

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
)

// Only shape constants and graph metadata are changed. Weight tensors,
// including the [1,512,384] position embedding, retain their original bytes.
func loadBatchGraph(dir string) ([]byte, error) {
	f, err := openAsset(dir, gpuModel.name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if err := requireAssetFile(f); err != nil {
		return nil, err
	}
	const modelBytes int64 = 73945956
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() != modelBytes {
		return nil, fmt.Errorf("guard batch model has unexpected size %d", info.Size())
	}
	source := make([]byte, int(modelBytes))
	if _, err := io.ReadFull(f, source); err != nil {
		return nil, err
	}
	return staticBatchGraph(source)
}

// source is exclusively owned by the caller and is modified in place after
// its publisher digest is verified. No derived model is written to disk.
func staticBatchGraph(source []byte) ([]byte, error) {
	digest := sha256.Sum256(source)
	if fmt.Sprintf("%x", digest) != gpuModel.sha {
		return nil, errors.New("guard batch model checksum mismatch")
	}
	var counts [6]int // attention, head merge, flattened GEMM, GEMM output, axes, I/O
	graphs := 0
	result, err := rewriteONNX(source, func(number protowire.Number, typ protowire.Type, payload []byte) ([]byte, bool, error) {
		if number != 7 || typ != protowire.BytesType {
			return payload, false, nil
		}
		graphs++
		graph, err := rewriteONNX(payload, func(number protowire.Number, typ protowire.Type, payload []byte) ([]byte, bool, error) {
			if typ != protowire.BytesType {
				return payload, false, nil
			}
			switch number {
			case 5:
				return payload, false, batchInitializer(payload, &counts)
			case 11, 12:
				return payload, false, batchValueInfo(payload, &counts)
			case 13:
				return nil, true, nil // Infer intermediate shapes from the modified graph.
			default:
				return payload, false, nil
			}
		})
		return graph, false, err
	})
	if err != nil {
		return nil, err
	}
	if graphs != 1 || counts != [6]int{12, 12, 25, 25, 2, 4} {
		return nil, fmt.Errorf("guard batch model has unexpected shapes: %v", counts)
	}
	return result, nil
}

func batchInitializer(tensor []byte, counts *[6]int) error {
	var kind uint64
	var name string
	var raw []byte
	if err := visitONNX(tensor, func(number protowire.Number, typ protowire.Type, payload []byte) error {
		switch {
		case number == 2 && typ == protowire.VarintType:
			kind, _ = protowire.ConsumeVarint(payload)
		case number == 8 && typ == protowire.BytesType:
			name = string(payload)
		case number == 9 && typ == protowire.BytesType:
			raw = payload
		}
		return nil
	}); err != nil {
		return err
	}
	if kind != 7 {
		return nil
	}
	var values [4]int64
	if len(raw)%8 != 0 || len(raw) > len(values)*8 {
		return errors.New("guard batch model has unexpected int64 initializer")
	}
	for i := range len(raw) / 8 {
		values[i] = int64(binary.LittleEndian.Uint64(raw[i*8:]))
	}
	switch {
	case len(raw) == 32 && values == [4]int64{1, -1, 12, 32}:
		binary.LittleEndian.PutUint64(raw, guardBatchRows)
		counts[0]++
	case len(raw) == 24 && values == [4]int64{1, 512, 384, 0} && strings.HasSuffix(name, "/attention/self/Concat_3_output_0"):
		binary.LittleEndian.PutUint64(raw, guardBatchRows)
		counts[1]++
	case len(raw) == 16 && values[0] == 512 && (values[1] == 384 || values[1] == 1536):
		binary.LittleEndian.PutUint64(raw, guardBatchRows*512)
		counts[2]++
	case len(raw) == 24 && values[0] == 1 && values[1] == 512 && (values[2] == 384 || values[2] == 1536 || values[2] == 21):
		binary.LittleEndian.PutUint64(raw, guardBatchRows)
		counts[3]++
	case len(raw) == 8 && (values[0] == 1 || values[0] == 2):
		counts[4]++ // Unsqueeze axes retain their original meaning.
	default:
		return errors.New("guard batch model has unknown int64 shape initializer")
	}
	return nil
}

func batchValueInfo(value []byte, counts *[6]int) error {
	return visitONNXField(value, 2, func(typ []byte) error {
		return visitONNXField(typ, 1, func(tensor []byte) error {
			return visitONNXField(tensor, 2, func(shape []byte) error {
				first := true
				return visitONNXField(shape, 1, func(dim []byte) error {
					if !first {
						return nil
					}
					first = false
					return visitONNX(dim, func(number protowire.Number, typ protowire.Type, payload []byte) error {
						if number != 1 || typ != protowire.VarintType || len(payload) != 1 || payload[0] != 1 {
							return errors.New("guard batch model has unexpected input/output batch dimension")
						}
						payload[0] = guardBatchRows
						counts[5]++
						return nil
					})
				})
			})
		})
	})
}

func visitONNXField(src []byte, want protowire.Number, visit func([]byte) error) error {
	return visitONNX(src, func(number protowire.Number, typ protowire.Type, payload []byte) error {
		if number == want && typ == protowire.BytesType {
			return visit(payload)
		}
		return nil
	})
}

func visitONNX(src []byte, visit func(protowire.Number, protowire.Type, []byte) error) error {
	_, err := rewriteONNX(src, func(number protowire.Number, typ protowire.Type, payload []byte) ([]byte, bool, error) {
		return payload, false, visit(number, typ, payload)
	})
	return err
}

// The unchanged path allocates nothing and retains the original wire bytes.
func rewriteONNX(src []byte, edit func(protowire.Number, protowire.Type, []byte) ([]byte, bool, error)) ([]byte, error) {
	original := src
	var out []byte
	for len(src) != 0 {
		number, typ, tagSize := protowire.ConsumeTag(src)
		if tagSize < 0 {
			return nil, protowire.ParseError(tagSize)
		}
		value := src[tagSize:]
		valueSize := protowire.ConsumeFieldValue(number, typ, value)
		if valueSize < 0 {
			return nil, protowire.ParseError(valueSize)
		}
		payload := value[:valueSize]
		if typ == protowire.BytesType {
			payload, _ = protowire.ConsumeBytes(payload)
		}
		updated, drop, err := edit(number, typ, payload)
		if err != nil {
			return nil, err
		}
		if len(updated) > len(payload) {
			return nil, errors.New("guard batch graph rewrite expanded a field")
		}
		changed := drop || len(updated) != len(payload) || (len(updated) > 0 && &updated[0] != &payload[0])
		if changed && out == nil {
			out = original[:len(original)-len(src)]
		}
		if !drop && out != nil {
			if changed {
				out = protowire.AppendTag(out, number, typ)
				if typ == protowire.BytesType {
					out = protowire.AppendBytes(out, updated)
				} else {
					out = append(out, updated...)
				}
			} else {
				out = append(out, src[:tagSize+valueSize]...)
			}
		}
		src = src[tagSize+valueSize:]
	}
	if out == nil {
		return original, nil
	}
	return out, nil
}
