package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const tokenizerSHA = "0cf3b235ef125658015a6c8026a5fe6f28088bf825101a990ec18a10200feef4"

type asset struct{ name, sha string }

var cpuModel = [...]asset{
	{"model_int8.onnx", "0a070d3113615e33ba3b84d6bd486f663a377c04c4b056e7381732179f51832a"},
	{"model_int8.onnx_data", "0ba34216ceead01e0ae2dfd8e46d52b67e7aee80b04f722d9b758613a91c0067"},
}

var gpuModel = asset{"model_fp16_static512.onnx", "ade35d3d5dbec10860d3cea5b25ad0facb27fa59c0e6547d91598afaa0012af6"}

// Workers link individual weight files to a separate read-only /models mount.
// Names and expected digests are compiled in; never pass request paths here.
func openAsset(dir, name string) (*os.File, error) {
	return os.Open(filepath.Join(dir, name)) //nolint:gosec // G703: operator-owned root and fixed names, SHA-256 checked before use.
}

func verifiedTokenizer(dir string) (_ []byte, err error) {
	const size = 1502881
	f, err := openAsset(dir, "tokenizer.json")
	if err != nil {
		return nil, fmt.Errorf("guard tokenizer: %w", err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	if err := requireAssetFile(f); err != nil {
		return nil, fmt.Errorf("guard tokenizer: %w", err)
	}
	b, err := io.ReadAll(io.LimitReader(f, size+1))
	if err != nil {
		return nil, fmt.Errorf("guard tokenizer: %w", err)
	}
	hash := sha256.Sum256(b)
	if len(b) != size || hex.EncodeToString(hash[:]) != tokenizerSHA {
		return nil, fmt.Errorf("guard: tokenizer.json checksum mismatch")
	}
	return b, nil
}

func verifyAssets(dir string, assets ...asset) error {
	for _, a := range assets {
		if err := verifyAsset(dir, a.name, a.sha); err != nil {
			return fmt.Errorf("%s: %w", a.name, err)
		}
	}
	return nil
}

func verifyAsset(dir, name, sha string) (err error) {
	f, err := openAsset(dir, name)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	if err := requireAssetFile(f); err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != sha {
		return fmt.Errorf("checksum mismatch")
	}
	return nil
}

func requireAssetFile(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("expected a regular asset file")
	}
	return nil
}
