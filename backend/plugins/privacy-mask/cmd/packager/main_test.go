package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/service"
)

func TestPackagerSignsManifestAndHashesEveryPackageFile(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	binary := filepath.Join(root, "privacy-mask")
	if err := os.WriteFile(binary, []byte("runtime fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	ui := filepath.Join(root, "ui")
	if err := os.Mkdir(ui, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"index.html": "<main>fixture</main>", "app.js": "'use strict'", "style.css": "main { color: #123; }"} {
		if err := os.WriteFile(filepath.Join(ui, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var archive bytes.Buffer
	config := options{binary: binary, ui: ui, target: "linux-amd64", keyID: "test-publisher"}
	keyFile := filepath.Join(root, "private.key")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(privateKey)), 0600); err != nil {
		t.Fatal(err)
	}
	config.keyFile = keyFile
	if err := packageTo(&archive, config); err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(archive.Bytes()), int64(archive.Len()))
	if err != nil {
		t.Fatal(err)
	}
	entries := make(map[string][]byte)
	for _, file := range reader.File {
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
	for name, expected := range value.Files {
		digest := sha256.Sum256(entries[name])
		if hex.EncodeToString(digest[:]) != expected {
			t.Fatalf("hash mismatch for %s", name)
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
}

func TestGeneratedArchiveInstallsThroughHostVerifier(t *testing.T) {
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
	for name, body := range map[string]string{"index.html": "<main>privacy mask</main>", "app.js": "'use strict'", "style.css": "main {}"} {
		if err := os.WriteFile(filepath.Join(ui, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	keyFile := filepath.Join(root, "publisher.key")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(privateKey)), 0600); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err := packageTo(&archive, options{binary: binary, ui: ui, target: "linux-amd64", keyFile: keyFile, keyID: "fixture-publisher"}); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.Plugins.DataDir = filepath.Join(root, "plugin-data")
	cfg.Plugins.MaxUploadBytes = 8 << 20
	cfg.Plugins.MaxUncompressedBytes = 128 << 20
	cfg.Plugins.TrustedPublishers = map[string]string{"fixture-publisher": base64.StdEncoding.EncodeToString(publicKey)}
	installer := service.NewPluginPackageInstaller(cfg, service.PluginHostInfo{Version: "v0.2.32", BuildType: "release"})
	installed, err := installer.Install(context.Background(), bytes.NewReader(archive.Bytes()), nil)
	if err != nil {
		t.Fatalf("host rejected package produced by packager: %v", err)
	}
	if installed.Manifest.ID != "microdog.privacy-mask" || installed.Manifest.Requires.ContentAPI != 1 || installed.Manifest.Requires.TransportAPI != 0 {
		t.Fatalf("unexpected content manifest: %#v", installed.Manifest)
	}
	if len(installed.Manifest.Capabilities) != 1 || installed.Manifest.Capabilities[0].ID != "gateway.content_processor.v1" || installed.Manifest.Capabilities[0].Platform != "*" || installed.Manifest.Capabilities[0].AccountType != "*" {
		t.Fatalf("unexpected capability: %#v", installed.Manifest.Capabilities)
	}
	if installed.State != service.PluginStateDisabled || installed.SignatureStatus != service.PluginSignatureTrusted || !installed.Compatibility.Compatible {
		t.Fatalf("host install state/verification mismatch: state=%s signature=%s compatible=%v", installed.State, installed.SignatureStatus, installed.Compatibility.Compatible)
	}
}

func TestPackagerRequiresSigningUnlessExplicitDevMode(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "privacy-mask")
	if err := os.WriteFile(binary, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	ui := filepath.Join(root, "ui")
	if err := os.Mkdir(ui, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"index.html": "<main></main>", "app.js": "'use strict'", "style.css": "main {}"} {
		if err := os.WriteFile(filepath.Join(ui, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	config := options{binary: binary, ui: ui, target: "linux-amd64"}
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
