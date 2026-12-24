package inference

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"unsafe"
)

// Change this generation with the pinned weights, tokenizer, kernels or
// decoding semantics. A heterogeneous worker fleet must not share answers.
const revision = "mask-v2/guard-7216b6a3b897ef90/ort-1.32.0/ov-2026.2/pf-935d86882f4b5dc6/ggml-3af5f5760e19"

func Generation(device string) string {
	sum := sha256.Sum256([]byte(revision + "/" + device))
	return hex.EncodeToString(sum[:])
}

func ValidDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := range len(s) {
		if (s[i] < '0' || s[i] > '9') && (s[i] < 'a' || s[i] > 'f') {
			return false
		}
	}
	return true
}

var windowSecret = func() (key [32]byte) {
	_, _ = rand.Read(key[:])
	return key
}()

// WindowKey is local to this process and a single loaded detector's cache.
// IDs are read in place, never retained. Call only with a nonempty partition.
func WindowKey[T int32 | int64](opts Options, ids []T) [32]byte {
	h := hmac.New(sha256.New, windowSecret[:])
	_, _ = h.Write([]byte(opts.Partition))
	if opts.Batching {
		_, _ = h.Write([]byte{1})
	} else {
		_, _ = h.Write([]byte{0})
	}
	_, _ = h.Write(unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(ids))), len(ids)*int(unsafe.Sizeof(T(0)))))
	var key [32]byte
	h.Sum(key[:0])
	return key
}
