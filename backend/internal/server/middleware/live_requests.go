package middleware

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/liverequest"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"

	"github.com/gin-gonic/gin"
)

// LiveRequests registers each gateway request in the shared live registry and
// observes response writes so in-flight token estimates and TTFT can be shown
// on the usage pages. Best-effort: without a store or request identity it is a
// pass-through, and the tracker never blocks or fails the gateway path.
func LiveRequests(store *liverequest.Store) gin.HandlerFunc {
	return func(c *gin.Context) {
		if store == nil || c.Request == nil {
			c.Next()
			return
		}
		// Only inference requests: discovery/status GETs and the hijacked
		// Responses WebSocket are not observable through the response writer.
		if c.Request.Method != http.MethodPost || !liveTrackedPath(c.Request.URL.Path) {
			c.Next()
			return
		}
		apiKey, ok := GetAPIKeyFromContext(c)
		if !ok || apiKey == nil {
			c.Next()
			return
		}
		requestID := liveRequestIDFromContext(c.Request.Context())
		if requestID == "" {
			c.Next()
			return
		}
		subject, _ := GetAuthSubjectFromContext(c)
		entry := liverequest.Entry{
			RequestID:   requestID,
			UserID:      subject.UserID,
			APIKeyID:    apiKey.ID,
			APIKeyName:  strings.TrimSpace(apiKey.Name),
			GroupID:     apiKey.GroupID,
			Endpoint:    c.Request.URL.Path,
			StartedAtMs: time.Now().UnixMilli(),
			RequestType: "sync",
		}
		if apiKey.User != nil {
			entry.UserName = strings.TrimSpace(apiKey.User.Username)
			if entry.UserName == "" {
				entry.UserName = strings.TrimSpace(apiKey.User.Email)
			}
		}
		if apiKey.Group != nil {
			entry.GroupName = strings.TrimSpace(apiKey.Group.Name)
		}

		tracker := liverequest.NewTracker(store, entry)
		c.Request = c.Request.WithContext(liverequest.WithTracker(c.Request.Context(), tracker))
		var requestBody *countingReadCloser
		if c.Request.Body != nil && c.Request.Body != http.NoBody {
			requestBody = &countingReadCloser{ReadCloser: c.Request.Body, tracker: tracker}
			c.Request.Body = requestBody
		}

		original := c.Writer
		c.Writer = &liveResponseWriter{ResponseWriter: original, tracker: tracker}
		defer func() {
			c.Writer = original
			if requestBody != nil {
				tracker.SetRequestBytes(requestBody.n)
			}
			if recovered := recover(); recovered != nil {
				tracker.Finish(true)
				panic(recovered)
			}
			tracker.Finish(original.Status() >= http.StatusBadRequest)
		}()
		c.Next()
	}
}

// liveTrackedPath reports whether a POST path is an inference request worth
// showing on the live page. Non-inference endpoints (token counting,
// embeddings, media generation, file uploads, realtime handshakes) are skipped
// so they do not add noise to the live and recently-finished lists.
func liveTrackedPath(path string) bool {
	p := strings.ToLower(strings.TrimSuffix(path, "/"))
	if p == "" {
		return false
	}
	if strings.HasSuffix(p, ":counttokens") {
		return false
	}
	nonInference := []string{
		"/count_tokens",
		"/counttokens",
		"/embeddings",
		"/images",
		"/videos",
		"/files",
		"/contents/generations",
		"/realtime",
		"/cachedcontents",
		"/audio",
		"/tts",
		"/stt",
		"/custom-voices",
		"/live",
	}
	for _, seg := range nonInference {
		if p == seg || strings.HasSuffix(p, seg) || strings.Contains(p, seg+"/") {
			return false
		}
	}
	return true
}

// liveRequestIDFromContext mirrors resolveUsageBillingRequestID for regular
// gateway requests so a finished live entry can be matched to its usage log.
func liveRequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if clientRequestID, _ := ctx.Value(ctxkey.ClientRequestID).(string); strings.TrimSpace(clientRequestID) != "" {
		return "client:" + strings.TrimSpace(clientRequestID)
	}
	if requestID, _ := ctx.Value(ctxkey.RequestID).(string); strings.TrimSpace(requestID) != "" {
		return "local:" + strings.TrimSpace(requestID)
	}
	return ""
}

// countingReadCloser counts the bytes read from a client request body and
// reports them to the tracker as they are read: usage recording can run on a
// worker before the handler returns and the middleware defer runs.
type countingReadCloser struct {
	io.ReadCloser
	tracker *liverequest.Tracker
	n       int64
}

func (r *countingReadCloser) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		r.n += int64(n)
		r.tracker.SetRequestBytes(r.n)
	}
	return n, err
}

type liveResponseWriter struct {
	gin.ResponseWriter
	tracker    *liverequest.Tracker
	sseChecked bool
	sse        bool
}

func (w *liveResponseWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if n > 0 {
		w.observe(p[:n])
	}
	return n, err
}

func (w *liveResponseWriter) WriteString(s string) (int, error) {
	n, err := w.ResponseWriter.WriteString(s)
	if n > 0 {
		w.observe([]byte(s[:n]))
	}
	return n, err
}

func (w *liveResponseWriter) observe(p []byte) {
	if !w.sseChecked {
		w.sseChecked = true
		contentType := strings.ToLower(w.Header().Get("Content-Type"))
		w.sse = strings.Contains(contentType, "text/event-stream") || looksLikeSSEPayload(p)
	}
	if w.sse {
		w.tracker.ObserveSSE(p)
		return
	}
	w.tracker.ObserveWrite(p)
}

// looksLikeSSEPayload catches streaming responses whose upstream omitted or
// mislabeled the Content-Type header; without it the tracker would treat the
// SSE framing as an opaque body and miss first-text/first-reasoning timing.
func looksLikeSSEPayload(p []byte) bool {
	trimmed := bytes.TrimLeft(p, " \t\r\n")
	for _, prefix := range [][]byte{[]byte("data:"), []byte("event:"), []byte("id:"), []byte("retry:"), []byte(":")} {
		if bytes.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}
