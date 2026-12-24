package plugin

import (
	"log/slog"
	"os"
	"strings"
)

// stderrWriter resolves os.Stderr on every write. go-plugin replaces
// os.Stderr after the plugin server starts so it can stream plugin output to
// the host; a handler that captured the original *os.File would bypass that.
type stderrWriter struct{}

func (stderrWriter) Write(p []byte) (int, error) { return os.Stderr.Write(p) }

// newLogger writes structured plugin events to stderr. The host forwards the
// plugin's stderr into its own logs; logs never include request content,
// originals, or mapping values.
func newLogger() *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PRIVACY_MASK_LOG_LEVEL"))) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	return slog.New(slog.NewJSONHandler(stderrWriter{}, &slog.HandlerOptions{Level: level})).With("plugin", ID)
}
