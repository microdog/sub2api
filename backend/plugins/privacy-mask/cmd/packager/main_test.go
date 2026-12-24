package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/service"
)

func packageFixture(t *testing.T, native bool) (options, ed25519.PublicKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	binary := filepath.Join(root, "privacy-mask")
	if err := os.WriteFile(binary, []byte("standalone runtime fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	ui := filepath.Join(root, "ui")
	if err := os.Mkdir(ui, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"index.html": "<script src=\"build.js\"></script><script src=\"i18n.js\"></script><script src=\"app.js\"></script>",
		"i18n.js":    "'use strict'",
		"app.js":     "'use strict'",
		"style.css":  "main {}",
		"build.js":   "throw new Error('source build.js must be replaced')",
	} {
		if err := os.WriteFile(filepath.Join(ui, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"LICENSE":                            "Privacy Mask license fixture\n",
		"COPYING":                            "GNU General Public License fixture\n",
		"backend/pkg/masking/LICENSE.magpie": "Magpie MIT license fixture\n",
		"backend/pkg/masking/LICENSE.bip39":  "BIP39 MIT license fixture\n",
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	keyFile := filepath.Join(root, "publisher.key")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(privateKey)), 0600); err != nil {
		t.Fatal(err)
	}
	return options{binary: binary, ui: ui, root: root, target: "linux-amd64", keyFile: keyFile, keyID: "fixture-publisher", native: native}, publicKey
}

func TestPackagerSignsManifestAndHashesEveryPackageFile(t *testing.T) {
	for _, variant := range []struct {
		name        string
		native      bool
		script      string
		description string
	}{
		{name: "External", script: "globalThis.privacyMaskNative = false;\n", description: "static Linux runtime"},
		{name: "Native", native: true, script: "globalThis.privacyMaskNative = true;\n", description: "system glibc"},
	} {
		t.Run(variant.name, func(t *testing.T) {
			config, publicKey := packageFixture(t, variant.native)
			var archive bytes.Buffer
			if err := packageTo(&archive, config); err != nil {
				t.Fatal(err)
			}
			reader, err := zip.NewReader(bytes.NewReader(archive.Bytes()), int64(archive.Len()))
			if err != nil {
				t.Fatal(err)
			}
			entries := make(map[string][]byte)
			for _, file := range reader.File {
				wantMode := os.FileMode(0644)
				if file.Name == "runtimes/"+config.target+"/privacy-mask" {
					wantMode = 0755
				}
				if file.Mode() != wantMode {
					t.Fatalf("package file %s has mode %v, want %v", file.Name, file.Mode(), wantMode)
				}
				input, err := file.Open()
				if err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(input)
				_ = input.Close()
				if err != nil {
					t.Fatal(err)
				}
				entries[file.Name] = data
			}
			var value manifest
			if err := json.Unmarshal(entries["manifest.json"], &value); err != nil {
				t.Fatal(err)
			}
			if value.Name != "Privacy Mask ("+variant.name+")" || !strings.Contains(value.Description, variant.description) {
				t.Fatalf("incorrect variant metadata: %#v", value)
			}
			payload, variantOK := bytes.CutPrefix(entries["ui/build.js"], []byte(variant.script+"globalThis.privacyMaskCategories = "))
			payload, suffixOK := bytes.CutSuffix(payload, []byte(";\n"))
			var categories []struct{ Kind string }
			if !variantOK || !suffixOK || json.Unmarshal(payload, &categories) != nil || len(categories) == 0 {
				t.Fatalf("missing or invalid packaged detector catalog for %s", variant.name)
			}
			for name, source := range map[string]string{
				"LICENSE":        "LICENSE",
				"COPYING":        "COPYING",
				"LICENSE.magpie": "backend/pkg/masking/LICENSE.magpie",
				"LICENSE.bip39":  "backend/pkg/masking/LICENSE.bip39",
			} {
				want, err := os.ReadFile(filepath.Join(config.root, filepath.FromSlash(source)))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(entries[name], want) {
					t.Fatalf("package notice %s differs from its source", name)
				}
			}
			for name, content := range entries {
				if name == "manifest.json" || name == "signature.json" {
					continue
				}
				digest := sha256.Sum256(content)
				if hex.EncodeToString(digest[:]) != value.Files[name] {
					t.Fatalf("missing or incorrect signed hash for %s", name)
				}
			}
			for name := range value.Files {
				if _, exists := entries[name]; !exists {
					t.Fatalf("signed file %s missing from archive", name)
				}
			}
			var signed signature
			if err := json.Unmarshal(entries["signature.json"], &signed); err != nil {
				t.Fatal(err)
			}
			signatureBytes, err := base64.StdEncoding.DecodeString(signed.Signature)
			if err != nil || signed.Algorithm != "ed25519" || signed.KeyID != config.keyID || !ed25519.Verify(publicKey, entries["manifest.json"], signatureBytes) {
				t.Fatal("package signature did not verify against exact manifest bytes")
			}
		})
	}
}

func TestGeneratedArchiveInstallsThroughHostVerifier(t *testing.T) {
	for _, variant := range []struct {
		name   string
		native bool
	}{
		{name: "External"},
		{name: "Native", native: true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			options, publicKey := packageFixture(t, variant.native)
			var archive bytes.Buffer
			if err := packageTo(&archive, options); err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{}
			cfg.Plugins.DataDir = filepath.Join(t.TempDir(), "plugin-data")
			cfg.Plugins.MaxUploadBytes = 8 << 20
			cfg.Plugins.MaxUncompressedBytes = 128 << 20
			cfg.Plugins.TrustedPublishers = map[string]string{options.keyID: base64.StdEncoding.EncodeToString(publicKey)}
			installer := service.NewPluginPackageInstaller(cfg, service.PluginHostInfo{Version: "v0.2.32", BuildType: "release"})
			installed, err := installer.Install(context.Background(), bytes.NewReader(archive.Bytes()), nil)
			if err != nil {
				t.Fatalf("host rejected package produced by packager: %v", err)
			}
			if installed.Manifest.ID != "microdog.privacy-mask" || installed.Manifest.Name != "Privacy Mask ("+variant.name+")" || installed.Manifest.Requires.ContentAPI != 1 || installed.Manifest.Requires.TransportAPI != 0 {
				t.Fatalf("unexpected content manifest: %#v", installed.Manifest)
			}
			if len(installed.Manifest.Capabilities) != 1 || installed.Manifest.Capabilities[0].ID != "gateway.content_processor.v1" || installed.Manifest.Capabilities[0].Platform != "*" || installed.Manifest.Capabilities[0].AccountType != "*" {
				t.Fatalf("unexpected capability: %#v", installed.Manifest.Capabilities)
			}
			if installed.State != service.PluginStateDisabled || installed.SignatureStatus != service.PluginSignatureTrusted || !installed.Compatibility.Compatible {
				t.Fatalf("host install state/verification mismatch: state=%s signature=%s compatible=%v", installed.State, installed.SignatureStatus, installed.Compatibility.Compatible)
			}
			for _, name := range []string{"manifest.json", "ui/build.js", "ui/i18n.js", "LICENSE", "COPYING", "LICENSE.magpie", "LICENSE.bip39"} {
				t.Run("tampered "+name, func(t *testing.T) {
					reader, err := zip.NewReader(bytes.NewReader(archive.Bytes()), int64(archive.Len()))
					if err != nil {
						t.Fatal(err)
					}
					var tampered bytes.Buffer
					writer := zip.NewWriter(&tampered)
					for _, entry := range reader.File {
						input, err := entry.Open()
						if err != nil {
							t.Fatal(err)
						}
						data, err := io.ReadAll(input)
						_ = input.Close()
						if err != nil {
							t.Fatal(err)
						}
						if entry.Name == name {
							data = append(data, ' ')
						}
						if err := addBytes(writer, entry.Name, data); err != nil {
							t.Fatal(err)
						}
					}
					if err := writer.Close(); err != nil {
						t.Fatal(err)
					}
					cfg.Plugins.DataDir = filepath.Join(t.TempDir(), "plugin-data")
					verifier := service.NewPluginPackageInstaller(cfg, service.PluginHostInfo{Version: "v0.2.32", BuildType: "release"})
					if _, err := verifier.Install(context.Background(), bytes.NewReader(tampered.Bytes()), nil); err == nil {
						t.Fatalf("host accepted tampered %s", name)
					}
				})
			}
		})
	}
}

func TestPackagerRequiresSigningUnlessExplicitDevMode(t *testing.T) {
	config, _ := packageFixture(t, false)
	config.keyFile = ""
	config.keyID = ""
	if err := packageTo(&bytes.Buffer{}, config); err == nil {
		t.Fatal("production package without a signer was accepted")
	}
	config.unsigned = true
	if err := packageTo(&bytes.Buffer{}, config); err != nil {
		t.Fatalf("explicit development package failed: %v", err)
	}
	config.keyID = "publisher"
	if err := packageTo(&bytes.Buffer{}, config); err == nil {
		t.Fatal("ambiguous unsigned/signing options were accepted")
	}
}

func TestNativeBuild(t *testing.T) {
	const pluginPath = "github.com/Wei-Shaw/sub2api/plugins/privacy-mask/cmd/privacy-mask"
	for _, test := range []struct {
		name, path, goos, goarch, tags, target string
		native, invalid                        bool
	}{
		{name: "native", path: pluginPath, goos: "linux", goarch: "amd64", target: "linux-amd64", native: true},
		{name: "portable", path: pluginPath, goos: "linux", goarch: "amd64", tags: "privacy_portable", target: "linux-amd64"},
		{name: "comma tags", path: pluginPath, goos: "linux", goarch: "amd64", tags: "other,privacy_portable,more", target: "linux-amd64"},
		{name: "space tags", path: pluginPath, goos: "linux", goarch: "amd64", tags: "other privacy_portable more", target: "linux-amd64"},
		{name: "similar tag", path: pluginPath, goos: "linux", goarch: "amd64", tags: "privacy_portable_extra", target: "linux-amd64", native: true},
		{name: "other architecture", path: pluginPath, goos: "linux", goarch: "arm64", target: "linux-arm64"},
		{name: "wrong package", path: "command-line-arguments", goos: "linux", goarch: "amd64", target: "linux-amd64", invalid: true},
		{name: "target mismatch", path: pluginPath, goos: "linux", goarch: "amd64", target: "linux-arm64", invalid: true},
		{name: "non Linux", path: pluginPath, goos: "darwin", goarch: "amd64", target: "darwin-amd64", invalid: true},
		{name: "missing architecture", path: pluginPath, goos: "linux", target: "linux-amd64", invalid: true},
		{name: "missing OS", path: pluginPath, goarch: "amd64", target: "linux-amd64", invalid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			info := &debug.BuildInfo{Path: test.path, Settings: []debug.BuildSetting{
				{Key: "-buildmode", Value: "exe"},
				{Key: "GOOS", Value: test.goos},
				{Key: "GOARCH", Value: test.goarch},
				{Key: "-tags", Value: test.tags},
			}}
			native, err := nativeBuild(info, test.target)
			if (err != nil) != test.invalid || native != test.native {
				t.Fatalf("nativeBuild() = %v, %v; want native=%v invalid=%v", native, err, test.native, test.invalid)
			}
		})
	}
}

func TestNativeBuildRejectsNonExecutableModes(t *testing.T) {
	for _, mode := range []string{"", "archive", "c-archive", "c-shared", "shared", "plugin"} {
		t.Run(mode, func(t *testing.T) {
			info := &debug.BuildInfo{
				Path: "github.com/Wei-Shaw/sub2api/plugins/privacy-mask/cmd/privacy-mask",
				Settings: []debug.BuildSetting{
					{Key: "-buildmode", Value: mode},
					{Key: "GOOS", Value: "linux"},
					{Key: "GOARCH", Value: "amd64"},
				},
			}
			if _, err := nativeBuild(info, "linux-amd64"); err == nil {
				t.Fatalf("non-executable build mode %q was accepted", mode)
			}
		})
	}
}

func TestValidateInterpreter(t *testing.T) {
	const glibc = "/lib64/ld-linux-x86-64.so.2\x00"
	for _, test := range []struct {
		name         string
		native       bool
		interpreters []string
		invalid      bool
	}{
		{name: "static external"},
		{name: "native glibc", native: true, interpreters: []string{glibc}},
		{name: "static native", native: true, invalid: true},
		{name: "external glibc", interpreters: []string{glibc}, invalid: true},
		{name: "external musl", interpreters: []string{"/lib/ld-musl-x86_64.so.1\x00"}, invalid: true},
		{name: "native musl", native: true, interpreters: []string{"/lib/ld-musl-x86_64.so.1\x00"}, invalid: true},
		{name: "native custom path", native: true, interpreters: []string{"/custom/ld-linux-x86-64.so.2\x00"}, invalid: true},
		{name: "unterminated", native: true, interpreters: []string{strings.TrimSuffix(glibc, "\x00")}, invalid: true},
		{name: "duplicate", native: true, interpreters: []string{glibc, glibc}, invalid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			file := &elf.File{}
			for _, interpreter := range test.interpreters {
				file.Progs = append(file.Progs, &elf.Prog{
					ProgHeader: elf.ProgHeader{Type: elf.PT_INTERP, Filesz: uint64(len(interpreter))},
					ReaderAt:   strings.NewReader(interpreter),
				})
			}
			if err := validateInterpreter(file, test.native); (err != nil) != test.invalid {
				t.Fatalf("validateInterpreter() = %v; want invalid=%v", err, test.invalid)
			}
		})
	}
}

func TestWritePackageRejectsNonPluginWithoutReplacingOutput(t *testing.T) {
	config, _ := packageFixture(t, false)
	output := filepath.Join(t.TempDir(), "privacy-mask.s2plugin")
	if err := os.WriteFile(output, []byte("existing package"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writePackage(output, config); err == nil {
		t.Fatal("non-Go binary was accepted")
	}
	data, err := os.ReadFile(output)
	if err != nil || string(data) != "existing package" {
		t.Fatalf("rejected input replaced output: %q, %v", data, err)
	}
}

func TestPackageInputRestrictions(t *testing.T) {
	for _, test := range []string{"empty", "oversized", "directory", "symlink", "signing key", "signing key hardlink"} {
		t.Run(test, func(t *testing.T) {
			config, _ := packageFixture(t, false)
			source := filepath.Join(config.ui, "app.js")
			switch test {
			case "empty":
				if err := os.Truncate(source, 0); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				if err := os.Truncate(source, 1<<20+1); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.Remove(source); err != nil {
					t.Fatal(err)
				}
				switch test {
				case "directory":
					if err := os.Mkdir(source, 0700); err != nil {
						t.Fatal(err)
					}
				case "symlink":
					if err := os.Symlink(config.binary, source); err != nil {
						t.Fatal(err)
					}
				case "signing key":
					config.keyFile = source
					if err := os.WriteFile(source, []byte(base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))), 0600); err != nil {
						t.Fatal(err)
					}
				case "signing key hardlink":
					if err := os.Link(config.keyFile, source); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := packageTo(&bytes.Buffer{}, config); err == nil {
				t.Fatal("unsafe package input was accepted")
			}
		})
	}
}
