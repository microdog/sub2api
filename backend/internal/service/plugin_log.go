package service

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
)

const maxPluginLogLine = 16 << 10

// pluginLogWriter forwards a plugin process stream into the host logger one
// line at a time. Plugin diagnostics are metadata only; request bodies,
// originals, and mapping values must never be written here.
type pluginLogWriter struct {
	pluginKey string
	stream    string
	mu        sync.Mutex
	partial   []byte
}

func newPluginLogWriter(pluginKey, stream string) *pluginLogWriter {
	return &pluginLogWriter{pluginKey: pluginKey, stream: stream}
}

func (w *pluginLogWriter) Write(p []byte) (int, error) {
	written := len(p)
	w.mu.Lock()
	defer w.mu.Unlock()
	for len(p) > 0 {
		if index := bytes.IndexByte(p, '\n'); index >= 0 {
			w.partial = append(w.partial, p[:index]...)
			w.emit(string(w.partial))
			w.partial = w.partial[:0]
			p = p[index+1:]
			continue
		}
		w.partial = append(w.partial, p...)
		if len(w.partial) > maxPluginLogLine {
			w.emit(string(w.partial[:maxPluginLogLine]) + "…[truncated]")
			w.partial = w.partial[:0]
		}
		break
	}
	return written, nil
}

func (w *pluginLogWriter) emit(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	if len(line) > maxPluginLogLine {
		line = line[:maxPluginLogLine] + "…[truncated]"
	}
	slog.Info("plugin_log", "plugin", w.pluginKey, "stream", w.stream, "message", line)
}
