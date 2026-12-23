package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/plugin"
)

type options struct {
	binary   string
	ui       string
	target   string
	keyFile  string
	keyID    string
	unsigned bool
}

type manifest struct {
	SchemaVersion int                     `json:"schema_version"`
	ID            string                  `json:"id"`
	Name          string                  `json:"name"`
	Version       string                  `json:"version"`
	Description   string                  `json:"description"`
	Author        string                  `json:"author"`
	Requires      requirements            `json:"requires"`
	Capabilities  []packageCapability     `json:"capabilities"`
	Runtimes      map[string]runtimeEntry `json:"runtimes"`
	UI            uiEntry                 `json:"ui"`
	Files         map[string]string       `json:"files"`
}

type requirements struct {
	Sub2API        string `json:"sub2api"`
	PluginProtocol int    `json:"plugin_protocol"`
	ContentAPI     int    `json:"content_api"`
	UIBridge       int    `json:"ui_bridge"`
}

type packageCapability struct {
	ID          string `json:"id"`
	Platform    string `json:"platform"`
	AccountType string `json:"account_type"`
}

type runtimeEntry struct {
	Path string `json:"path"`
}
type uiEntry struct {
	Entrypoint string `json:"entrypoint"`
}
type signature struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

func main() {
	var config options
	var output string
	flag.StringVar(&config.binary, "binary", "", "Built privacy-mask executable")
	flag.StringVar(&config.ui, "ui", "plugins/privacy-mask/ui", "Privacy Mask UI directory")
	flag.StringVar(&config.target, "target", runtime.GOOS+"-"+runtime.GOARCH, "Executable platform in goos-goarch form")
	flag.StringVar(&config.keyFile, "signing-key", "", "Private Ed25519 key file, PKCS#8 PEM or Base64 seed/private key")
	flag.StringVar(&config.keyID, "key-id", "", "Configured trusted publisher key ID")
	flag.BoolVar(&config.unsigned, "unsigned-dev", false, "Explicitly produce an unsigned development package")
	flag.StringVar(&output, "output", "privacy-mask.s2plugin", "Destination package")
	flag.Parse()
	if err := writePackage(output, config); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(output)
}

func writePackage(output string, config options) error {
	if strings.ToLower(filepath.Ext(output)) != ".s2plugin" {
		return errors.New("output must have the .s2plugin extension")
	}
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(output), ".privacy-mask-*.s2plugin")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := packageTo(file, config); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Chmod(file.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(file.Name(), output)
}

func packageTo(destination io.Writer, config options) error {
	if config.binary == "" || !regexp.MustCompile(`^[a-z0-9]+-[a-z0-9]+$`).MatchString(config.target) {
		return errors.New("a binary and a valid target are required")
	}
	if config.unsigned && (config.keyFile != "" || config.keyID != "") {
		return errors.New("unsigned development mode cannot include signing options")
	}
	var privateKey ed25519.PrivateKey
	if !config.unsigned {
		if config.keyFile == "" || strings.TrimSpace(config.keyID) == "" {
			return errors.New("production packaging requires -signing-key and -key-id, or explicit -unsigned-dev for local development")
		}
		var err error
		privateKey, err = readSigningKey(config.keyFile)
		if err != nil {
			return err
		}
	}
	binaryName := "privacy-mask"
	if strings.HasPrefix(config.target, "windows-") {
		binaryName += ".exe"
	}
	binaryPath := "runtimes/" + config.target + "/" + binaryName
	inputs := map[string]string{
		binaryPath:      config.binary,
		"ui/index.html": filepath.Join(config.ui, "index.html"),
		"ui/app.js":     filepath.Join(config.ui, "app.js"),
		"ui/style.css":  filepath.Join(config.ui, "style.css"),
	}
	archive := zip.NewWriter(destination)
	defer archive.Close()
	files := make(map[string]string, len(inputs))
	names := make([]string, 0, len(inputs))
	for name := range inputs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		limit := int64(1 << 20)
		mode := os.FileMode(0644)
		if name == binaryPath {
			limit = 128 << 20
			mode = 0755
		}
		hash, err := addFile(archive, name, inputs[name], config.keyFile, mode, limit)
		if err != nil {
			return err
		}
		files[name] = hash
	}
	value := manifest{
		SchemaVersion: 1, ID: plugin.ID, Name: "Privacy Mask", Version: plugin.Version,
		Description:  "Reversible text masking with rules, optional local or remote privacy models, and encrypted scoped mappings",
		Author:       "microdog",
		Requires:     requirements{Sub2API: ">=0.2.32", PluginProtocol: 1, ContentAPI: 1, UIBridge: 1},
		Capabilities: []packageCapability{{ID: "gateway.content_processor.v1", Platform: "*", AccountType: "*"}},
		Runtimes:     map[string]runtimeEntry{config.target: {Path: binaryPath}},
		UI:           uiEntry{Entrypoint: "ui/index.html"}, Files: files,
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if err := addBytes(archive, "manifest.json", raw); err != nil {
		return err
	}
	if !config.unsigned {
		signed, err := json.Marshal(signature{
			Algorithm: "ed25519", KeyID: config.keyID,
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, raw)),
		})
		if err != nil {
			return err
		}
		if err := addBytes(archive, "signature.json", signed); err != nil {
			return err
		}
	}
	return archive.Close()
}

func addFile(archive *zip.Writer, name, source, keyFile string, mode os.FileMode, limit int64) (string, error) {
	info, err := os.Lstat(source)
	if err != nil {
		return "", fmt.Errorf("read package input %s: %w", name, err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return "", fmt.Errorf("package input %s must be a bounded regular nonempty file", name)
	}
	if keyFile != "" {
		keyInfo, err := os.Stat(keyFile)
		if err != nil || os.SameFile(info, keyInfo) {
			return "", errors.New("signing material cannot be a package input")
		}
	}
	file, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer file.Close()
	header := &zip.FileHeader{Name: name, Method: zip.Store}
	header.SetMode(mode)
	entry, err := archive.CreateHeader(header)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	count, err := io.Copy(io.MultiWriter(entry, hash), io.LimitReader(file, limit+1))
	if err != nil {
		return "", err
	}
	if count != info.Size() || count > limit {
		return "", errors.New("package input changed or exceeded its size limit")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func addBytes(archive *zip.Writer, name string, value []byte) error {
	entry, err := archive.Create(name)
	if err != nil {
		return err
	}
	_, err = entry.Write(value)
	return err
}

func readSigningKey(path string) (ed25519.PrivateKey, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("unable to open signing key file")
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 64<<10+1))
	if err != nil || len(raw) > 64<<10 {
		return nil, errors.New("unable to read bounded signing key file")
	}
	if block, rest := pem.Decode(raw); block != nil {
		if block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("signing key must be a single PKCS#8 private key")
		}
		value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("unable to parse PKCS#8 signing key")
		}
		key, ok := value.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("signing key must use Ed25519")
		}
		return key, nil
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, errors.New("signing key must be PKCS#8 PEM or standard Base64")
	}
	switch len(decoded) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	case ed25519.PrivateKeySize:
		key := ed25519.NewKeyFromSeed(decoded[:ed25519.SeedSize])
		if bytes.Equal(key, decoded) {
			return key, nil
		}
	}
	return nil, errors.New("invalid Ed25519 signing key size or representation")
}
