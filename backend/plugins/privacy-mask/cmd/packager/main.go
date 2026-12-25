package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"debug/buildinfo"
	"debug/elf"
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
	"runtime/debug"
	"sort"
	"strings"
	"unicode"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/plugin"
)

type options struct {
	binary   string
	ui       string
	root     string
	target   string
	keyFile  string
	keyID    string
	unsigned bool
	native   bool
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
	flag.StringVar(&config.root, "root", "..", "Repository root containing license notices")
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
	native, err := inspectBinary(config.binary, config.target)
	if err != nil {
		return err
	}
	config.native = native
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(output), ".privacy-mask-*.s2plugin")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }()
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

func inspectBinary(path, target string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, fmt.Errorf("read plugin binary: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 128<<20 {
		return false, errors.New("plugin binary must be a bounded regular nonempty file")
	}
	file, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = file.Close() }()
	build, err := buildinfo.Read(file)
	if err != nil {
		return false, fmt.Errorf("read plugin Go build information: %w", err)
	}
	native, err := nativeBuild(build, target)
	if err != nil {
		return false, err
	}
	executable, err := elf.NewFile(file)
	if err != nil {
		return false, fmt.Errorf("plugin binary must be a Linux ELF executable: %w", err)
	}
	if executable.Type != elf.ET_EXEC && executable.Type != elf.ET_DYN {
		return false, errors.New("plugin binary must be a Linux ELF executable")
	}
	if err := validateInterpreter(executable, native); err != nil {
		return false, err
	}
	return native, nil
}

func nativeBuild(info *debug.BuildInfo, target string) (bool, error) {
	if info.Path != "github.com/Wei-Shaw/sub2api/plugins/privacy-mask/cmd/privacy-mask" {
		return false, errors.New("binary must be built from the Privacy Mask plugin command")
	}
	var goos, goarch, buildMode string
	portable := false
	for _, setting := range info.Settings {
		switch setting.Key {
		case "-buildmode":
			buildMode = setting.Value
		case "GOOS":
			goos = setting.Value
		case "GOARCH":
			goarch = setting.Value
		case "-tags":
			for _, tag := range strings.FieldsFunc(setting.Value, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
				if tag == "privacy_portable" {
					portable = true
				}
			}
		}
	}
	if buildMode != "exe" && buildMode != "pie" {
		return false, errors.New("plugin binary must use the Go exe or pie build mode")
	}
	if goos != "linux" || goarch == "" {
		return false, errors.New("plugin binary must be built for Linux with recorded GOOS and GOARCH")
	}
	if target != goos+"-"+goarch {
		return false, fmt.Errorf("target %q does not match plugin binary platform %s-%s", target, goos, goarch)
	}
	return goarch == "amd64" && !portable, nil
}

func validateInterpreter(executable *elf.File, native bool) error {
	const expected = "/lib64/ld-linux-x86-64.so.2\x00"
	found := false
	for _, program := range executable.Progs {
		if program.Type != elf.PT_INTERP {
			continue
		}
		if !native {
			return errors.New("external plugin binary must be static without an ELF runtime interpreter")
		}
		if found || program.Filesz != uint64(len(expected)) {
			return errors.New("native plugin binary must use /lib64/ld-linux-x86-64.so.2")
		}
		var interpreter [len(expected)]byte
		if _, err := program.ReadAt(interpreter[:], 0); err != nil || string(interpreter[:]) != expected {
			return errors.New("native plugin binary must use /lib64/ld-linux-x86-64.so.2")
		}
		found = true
	}
	if native && !found {
		return errors.New("native plugin binary requires the glibc interpreter /lib64/ld-linux-x86-64.so.2")
	}
	return nil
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
	binaryPath := "runtimes/" + config.target + "/privacy-mask"
	inputs := map[string]string{
		binaryPath:       config.binary,
		"ui/index.html":  filepath.Join(config.ui, "index.html"),
		"ui/i18n.js":     filepath.Join(config.ui, "i18n.js"),
		"ui/app.js":      filepath.Join(config.ui, "app.js"),
		"ui/style.css":   filepath.Join(config.ui, "style.css"),
		"LICENSE":        filepath.Join(config.root, "LICENSE"),
		"COPYING":        filepath.Join(config.root, "COPYING"),
		"LICENSE.magpie": filepath.Join(config.root, "backend", "pkg", "masking", "LICENSE.magpie"),
		"LICENSE.bip39":  filepath.Join(config.root, "backend", "pkg", "masking", "LICENSE.bip39"),
	}
	archive := zip.NewWriter(destination)
	files := make(map[string]string, len(inputs)+1)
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
	variant := "External"
	description := "Reversible text masking with rules, external privacy models, and encrypted scoped mappings. Uses a static Linux runtime"
	buildScript := []byte("globalThis.privacyMaskNative = false;\n")
	if config.native {
		variant = "Native"
		description = "Reversible text masking with rules, internal CPU and external privacy models, and encrypted scoped mappings. Requires Linux amd64 with system glibc"
		buildScript = []byte("globalThis.privacyMaskNative = true;\n")
	}
	categories, err := json.Marshal(masking.Categories())
	if err != nil {
		return err
	}
	buildScript = append(buildScript, "globalThis.privacyMaskCategories = "...)
	buildScript = append(buildScript, categories...)
	buildScript = append(buildScript, ';', '\n')
	if err := addBytes(archive, "ui/build.js", buildScript); err != nil {
		return err
	}
	digest := sha256.Sum256(buildScript)
	files["ui/build.js"] = hex.EncodeToString(digest[:])
	value := manifest{
		SchemaVersion: 1, ID: plugin.ID, Name: "Privacy Mask (" + variant + ")", Version: plugin.Version,
		Description:  description,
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
	defer func() { _ = file.Close() }()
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
	header := &zip.FileHeader{Name: name, Method: zip.Deflate}
	header.SetMode(0644)
	entry, err := archive.CreateHeader(header)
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
	defer func() { _ = file.Close() }()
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
