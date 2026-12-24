package plugin

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/detectors"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/remote"
)

// Deployment inputs, not fields supplied by the browser or gateway. The
// host clears the plugin environment. Packagers can set these with -X.
var (
	assetRoot  = "/opt/sub2api/privacy-mask"
	remoteRoot = "/etc/sub2api/privacy-mask"
)

func openBackend(ctx context.Context, m *modelConfig, names []string) (backend, error) {
	if m.Mode == "internal" {
		return detectors.Open(ctx, assetRoot, "cpu", m.CPUThreads, names)
	}
	endpoint, err := deploymentValue("endpoint")
	if err != nil {
		return nil, err
	}
	token, err := deploymentValue("token")
	if err != nil {
		return nil, err
	}
	var roots *x509.CertPool
	pem, err := os.ReadFile(filepath.Join(remoteRoot, "ca.pem"))
	if err == nil {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid inference CA certificate")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return remote.New(endpoint, token, roots)
}

func deploymentValue(name string) (_ string, err error) {
	file, err := os.Open(filepath.Join(remoteRoot, name))
	const maxValue = 4096 + 2 // permit a CRLF after a full-length token
	if err != nil {
		return "", err
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	data, err := io.ReadAll(io.LimitReader(file, maxValue+1))
	if err != nil || len(data) > maxValue {
		return "", errors.New("invalid inference service configuration")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r"), nil
}
