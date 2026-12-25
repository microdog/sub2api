package migrations

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUsageLogRequestTelemetryMigration(t *testing.T) {
	content, err := FS.ReadFile("255_usage_log_request_telemetry.sql")
	require.NoError(t, err)

	sql := strings.Join(strings.Fields(string(content)), " ")
	for _, column := range []string{
		"ttfb_ms INTEGER",
		"first_text_ms INTEGER",
		"first_reasoning_ms INTEGER",
		"request_bytes BIGINT",
		"response_bytes BIGINT",
		"upstream_bytes BIGINT",
		"reasoning_tokens INTEGER",
		"stop_reason VARCHAR(64)",
	} {
		require.Contains(t, sql, "ADD COLUMN IF NOT EXISTS "+column)
	}
}
