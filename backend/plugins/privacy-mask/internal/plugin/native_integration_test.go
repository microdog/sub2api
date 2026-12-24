//go:build linux && amd64 && !privacy_portable

package plugin

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/detectors"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/remote"
	"github.com/stretchr/testify/require"
)

// The same real model weights and policy must yield byte-identical prepared
// bodies in both modes. The network side uses the actual authenticated TLS
// handler; an echoed completion must recover the exact client text in both.
func TestNativeInferenceInternalAndServiceParity(t *testing.T) {
	root := os.Getenv("PRIVACY_TEST_ROOT")
	if root == "" {
		t.Skip("set PRIVACY_TEST_ROOT to a Linux installation with both CPU models")
	}
	previous := assetRoot
	assetRoot = root
	t.Cleanup(func() { assetRoot = previous })
	names := []string{inference.Guard, inference.Filter}
	pool, err := detectors.Open(t.Context(), root, "cpu", 0, names)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	handler, err := remote.NewHandler(pool, fixtureToken, "cpu", names)
	require.NoError(t, err)
	useInferenceEndpoint(t, handler)
	const policy = `{"secrets":true,"personal":true,"words":["project-nightjar"]}`
	for _, selected := range [][]string{{inference.Guard}, {inference.Filter}, names} {
		t.Run(strings.Join(selected, "+"), func(t *testing.T) {
			local := modelServer(t, "internal", policy, selected...)
			external := modelServer(t, "external", policy, selected...)
			for _, s := range []*Server{local, external} {
				raw, err := json.Marshal(s.config.Load().config)
				require.NoError(t, err)
				check, err := s.TestConfig(t.Context(), &pluginv1.TestConfigRequest{ConfigJson: raw})
				require.NoError(t, err)
				require.True(t, check.Success, check.Message)
			}
			for _, tc := range []struct{ input, name string }{
				{"My name is Jane Doe. Please contact me at jane.doe@example.org about project-nightjar.", "Jane Doe"},
				{"请联系张伟，收货地址：北京市海淀区中关村大街 27 号。", "张伟"},
			} {
				a, b := processText(t, local, tc.input), processText(t, external, tc.input)
				require.True(t, a.decision.Allowed && b.decision.Allowed)
				// The English name must come from the model rather than a rule.
				// Unicode coverage can differ between model families, not between modes.
				if tc.name == "Jane Doe" || selected[0] == inference.Guard {
					require.NotContains(t, a.prepared.String(), tc.name)
					require.Regexp(t, `__D\.[A-Za-z0-9_-]{16}__`, a.prepared.String())
				}
				require.NotContains(t, a.prepared.String(), "project-nightjar")
				require.Equal(t, a.prepared.Bytes(), b.prepared.Bytes())
				require.Equal(t, a.decision.Hits, b.decision.Hits)
			}
		})
	}
}
