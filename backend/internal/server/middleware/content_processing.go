package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"

	pkghttputil "github.com/Wei-Shaw/sub2api/internal/pkg/httputil"
	"github.com/Wei-Shaw/sub2api/internal/pkg/requestmodel"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

const (
	contentProtocolAnthropic = "anthropic"
	contentProtocolResponses = "responses"
	contentProtocolChat      = "chat"
	contentProtocolGemini    = "gemini"
	contentProtocolText      = "text"
)

type contentSession interface {
	StartResponse(int, http.Header) error
	WriteResponse([]byte, io.Writer) error
	FlushResponse(io.Writer) error
	FinishResponse(io.Writer) error
	Close()
}

type contentAdmission interface {
	start(service.ContentRequestInfo, []byte) (contentSession, []byte, error)
}

type contentProcessor interface {
	admit(context.Context, service.ContentIdentity) (contentAdmission, error)
}

type managerContentProcessor struct{ manager *service.PluginManager }

func (p managerContentProcessor) admit(ctx context.Context, identity service.ContentIdentity) (contentAdmission, error) {
	if p.manager == nil {
		return nil, nil
	}
	admission, err := p.manager.ContentAdmission(ctx, identity)
	if err != nil || admission == nil {
		return nil, err
	}
	return managerContentAdmission{admission: admission}, nil
}

type managerContentAdmission struct{ admission *service.ContentAdmission }

func (a managerContentAdmission) start(info service.ContentRequestInfo, body []byte) (contentSession, []byte, error) {
	return a.admission.Start(info, body)
}

type contentRouteKind uint8

const (
	contentRouteDiscovery contentRouteKind = iota
	contentRouteSupported
	contentRouteUnsupported
)

// ContentProcessing installs the gateway content boundary. It is deliberately
// independent of transport/account scheduling: the only identity sent to a
// content plugin comes from the authenticated API key in the request context.
// A nil manager keeps the pre-plugin behavior byte-for-byte unchanged.
func ContentProcessing(manager *service.PluginManager, bodyLimits ...int64) gin.HandlerFunc {
	return contentProcessingWithProcessor(managerContentProcessor{manager: manager}, bodyLimits...)
}

func contentProcessingWithProcessor(processor contentProcessor, bodyLimits ...int64) gin.HandlerFunc {
	maxBodyBytes := int64(0)
	textMaxBodyBytes := int64(0)
	if len(bodyLimits) > 0 {
		maxBodyBytes = bodyLimits[0]
	}
	if len(bodyLimits) > 1 {
		textMaxBodyBytes = bodyLimits[1]
	}
	return func(c *gin.Context) {
		kind, protocol := classifyContentRoute(c)
		if kind == contentRouteDiscovery {
			c.Next()
			return
		}
		// Decide from the authenticated key, never a body, header, or upstream
		// fallback group. Excluded requests must not enter the text-only path.
		apiKey, ok := GetAPIKeyFromContext(c)
		var identity service.ContentIdentity
		if ok && apiKey != nil {
			identity.UserID, identity.APIKeyID = apiKey.UserID, apiKey.ID
			if apiKey.GroupID != nil {
				identity.GroupID = *apiKey.GroupID
			}
		}
		var admission contentAdmission
		var err error
		if processor != nil {
			admission, err = processor.admit(c.Request.Context(), identity)
		}
		if err != nil {
			writeContentProcessingError(c, err)
			c.Abort()
			return
		}
		if admission == nil {
			// Globally disabled or explicitly excluded for this group.
			c.Next()
			return
		}
		if kind == contentRouteUnsupported {
			writeContentError(c, http.StatusUnsupportedMediaType, "Content masking does not support this endpoint or operation")
			c.Abort()
			return
		}

		if !ok || apiKey == nil {
			writeContentError(c, http.StatusUnauthorized, "Invalid API key")
			c.Abort()
			return
		}

		body, err := pkghttputil.ReadRequestBodyWithPrealloc(c.Request)
		if err != nil {
			if RejectRequestBodyReadError(c, "middleware.content_processing", err) {
				return
			}
			AbortWithRequestBodyReadFailure(c, "middleware.content_processing", err)
			return
		}
		if isUnsupportedContentBody(c, body) {
			writeContentError(c, http.StatusUnsupportedMediaType, "Content masking supports text JSON only; image, file, audio, video, and remote attachments are not supported")
			c.Abort()
			return
		}

		requestMaxBytes := maxBodyBytes
		if protocol == contentProtocolText && textMaxBodyBytes > 0 {
			requestMaxBytes = textMaxBodyBytes
		}
		if requestMaxBytes <= 0 {
			requestMaxBytes = int64(len(body))
		}
		session, masked, err := admission.start(service.ContentRequestInfo{
			Identity: identity, Protocol: protocol, Path: requestPath(c), MaxBodyBytes: requestMaxBytes,
		}, body)
		if err != nil {
			writeContentProcessingError(c, err)
			c.Abort()
			return
		}
		if session == nil {
			writeContentError(c, http.StatusServiceUnavailable, "Content processing unavailable")
			c.Abort()
			return
		}

		// StartContentProcessing returns the complete, bounded request body. Do
		// not retain the compressed representation for downstream readers.
		requestmodel.ResetRequestBody(c.Request, masked)
		c.Request.Header.Del("Content-Encoding")
		c.Request.Header.Del("Content-Length")
		c.Request.ContentLength = int64(len(masked))

		wrapped := &contentResponseWriter{ResponseWriter: c.Writer, session: session}
		c.Writer = wrapped
		handlerReturned := false
		defer func() {
			defer session.Close()
			if !handlerReturned {
				// Let the outer recovery middleware write its error response.
				c.Writer = wrapped.ResponseWriter
				return
			}
			if err := wrapped.finish(); err != nil && !wrapped.headerCommitted {
				c.Writer = wrapped.ResponseWriter
				writeContentProcessingError(c, err)
			}
		}()
		c.Next()
		handlerReturned = true
	}
}

func classifyContentRoute(c *gin.Context) (contentRouteKind, string) {
	path := requestPath(c)
	method := ""
	if c.Request != nil {
		method = c.Request.Method
	}
	if method == http.MethodGet {
		if isContentDiscoveryPath(path) {
			return contentRouteDiscovery, ""
		}
		return contentRouteUnsupported, ""
	}
	if method == http.MethodDelete {
		return contentRouteUnsupported, ""
	}
	if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch {
		return contentRouteUnsupported, ""
	}

	switch {
	case strings.HasSuffix(path, "/messages") || strings.HasSuffix(path, "/messages/count_tokens"):
		return contentRouteSupported, contentProtocolAnthropic
	case strings.Contains(path, "/responses"):
		if !service.IsForwardableOpenAIResponsesRequestPath(c) {
			return contentRouteUnsupported, ""
		}
		return contentRouteSupported, contentProtocolResponses
	case strings.HasSuffix(path, "/chat/completions"):
		return contentRouteSupported, contentProtocolChat
	case strings.Contains(path, "/models/") && strings.HasPrefix(path, "/v1beta/") || strings.Contains(path, "/models/") && strings.HasPrefix(path, "/antigravity/v1beta/"):
		action := ""
		if i := strings.LastIndex(path, ":"); i >= 0 {
			action = path[i+1:]
		}
		switch action {
		case "generateContent", "streamGenerateContent", "countTokens":
			return contentRouteSupported, contentProtocolGemini
		default:
			return contentRouteUnsupported, ""
		}
	case strings.HasSuffix(path, "/systemone"), strings.HasSuffix(path, "/alpha/search"), strings.HasSuffix(path, "/embeddings"), strings.HasSuffix(path, "/web_search"), strings.HasSuffix(path, "/x_search"):
		return contentRouteSupported, contentProtocolText
	case strings.Contains(path, "/images"), strings.Contains(path, "/videos"), strings.Contains(path, "/files"), strings.Contains(path, "/realtime"), strings.Contains(path, "/live"), strings.Contains(path, "/tts"), strings.Contains(path, "/stt"), strings.Contains(path, "/custom-voices"), strings.Contains(path, "/cachedContents"), strings.Contains(path, "/interactions"), strings.Contains(path, "/contents/generations"):
		return contentRouteUnsupported, ""
	default:
		// Registered mutating gateway operations not explicitly supported by the
		// protocol map fail closed while the content capability is active.
		return contentRouteUnsupported, ""
	}
}

func isContentDiscoveryPath(path string) bool {
	if strings.HasSuffix(path, "/models") || strings.HasSuffix(path, "/usage") || strings.HasSuffix(path, "/sub2api/billing") {
		return true
	}
	idx := strings.LastIndex(path, "/models/")
	if idx < 0 {
		return false
	}
	model := path[idx+len("/models/"):]
	return model != "" && !strings.Contains(model, "/") && !strings.Contains(model, ":")
}

func requestPath(c *gin.Context) string {
	if c == nil || c.Request == nil || c.Request.URL == nil {
		return ""
	}
	return c.Request.URL.Path
}

func isUnsupportedContentBody(c *gin.Context, body []byte) bool {
	contentType := strings.ToLower(c.GetHeader("Content-Type"))
	if strings.HasPrefix(contentType, "multipart/") || strings.HasPrefix(contentType, "application/x-www-form-urlencoded") {
		return true
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return false
	}
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		return false // The plugin owns protocol JSON validation and safe errors.
	}
	return containsUnsupportedAttachment(value, "")
}

func containsUnsupportedAttachment(value any, key string) bool {
	key = strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "_", ""), "-", ""))
	if explicitAttachmentField(key) {
		return true
	}
	switch v := value.(type) {
	case map[string]any:
		if typ, ok := v["type"].(string); ok && attachmentBlockType(typ) {
			return true
		}
		for k, child := range v {
			normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(k, "_", ""), "-", ""))
			if normalized == "mediatype" || normalized == "mimetype" {
				if media, ok := child.(string); ok {
					media = strings.ToLower(media)
					if strings.HasPrefix(media, "image/") || strings.HasPrefix(media, "audio/") || strings.HasPrefix(media, "video/") {
						return true
					}
				}
			}
			// Tool declarations commonly contain arbitrary words such as
			// image_count or file_path. They are schemas, not user content.
			if normalized == "tools" || normalized == "tool" || normalized == "toolchoice" {
				if containsAttachmentTypeOnly(child) {
					return true
				}
				continue
			}
			if containsUnsupportedAttachment(child, k) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if containsUnsupportedAttachment(child, key) {
				return true
			}
		}
	case string:
		lower := strings.ToLower(v)
		if (explicitAttachmentField(key) || key == "inline_data" || key == "inlinedata") &&
			(strings.HasPrefix(lower, "data:") || strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")) {
			return true
		}
	}
	return false
}

func containsAttachmentTypeOnly(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		if typ, ok := v["type"].(string); ok && attachmentBlockType(typ) {
			return true
		}
		for _, child := range v {
			if containsAttachmentTypeOnly(child) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if containsAttachmentTypeOnly(child) {
				return true
			}
		}
	}
	return false
}

func explicitAttachmentField(key string) bool {
	switch key {
	case "imageurl", "inputimage", "imagedata", "filedata", "inputfile", "audiodata", "inputaudio", "videodata", "inputvideo", "inlinedata", "inline_data":
		return true
	default:
		return false
	}
}

func attachmentBlockType(typ string) bool {
	typ = strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(typ), "_", ""), "-", ""))
	switch typ {
	case "image", "imageurl", "inputimage", "inputfile", "file", "filedata", "inlinedata", "inputaudio", "audio", "inputvideo", "video":
		return true
	default:
		return false
	}
}

func writeContentProcessingError(c *gin.Context, err error) {
	var processingErr *service.ContentProcessingError
	if errors.As(err, &processingErr) && processingErr != nil {
		status := processingErr.StatusCode
		if status < 400 || status > 599 {
			status = http.StatusServiceUnavailable
		}
		message := processingErr.Message
		if message == "" {
			message = "Content processing unavailable"
		}
		attrs := []any{"path", requestPath(c), "status", status, "error_type", processingErr.Type}
		if status >= 500 {
			slog.Warn("content_processing_failed", attrs...)
		} else {
			slog.Debug("content_processing_failed", attrs...)
		}
		writeContentError(c, status, message)
		return
	}
	slog.Warn("content_processing_failed", "path", requestPath(c), "status", http.StatusServiceUnavailable, "error_type", "content_processing_unavailable")
	writeContentError(c, http.StatusServiceUnavailable, "Content processing unavailable")
}

func writeContentError(c *gin.Context, status int, message string) {
	path := requestPath(c)
	if strings.HasPrefix(path, "/v1beta/") || strings.HasPrefix(path, "/antigravity/v1beta/") {
		GoogleErrorWriter(c, status, message)
		return
	}
	if strings.Contains(path, "/messages") || strings.HasSuffix(path, "/systemone") || strings.HasPrefix(path, "/antigravity/v1/") {
		AnthropicErrorWriter(c, status, message)
		return
	}
	c.JSON(status, gin.H{"error": gin.H{"message": message, "type": "invalid_request_error", "code": "content_processing_unavailable"}})
}

type contentResponseWriter struct {
	gin.ResponseWriter
	session         contentSession
	started         bool
	finished        bool
	startErr        error
	finishErr       error
	stickyErr       error
	status          int
	headerCommitted bool
	staging         bytes.Buffer
}

func (w *contentResponseWriter) WriteHeader(code int) {
	if code <= 0 || w.headerCommitted || w.stickyErr != nil {
		return
	}
	w.status = code
}

func (w *contentResponseWriter) WriteHeaderNow() {
	if err := w.ensureStarted(); err != nil {
		return
	}
	w.commitHeader()
}

func (w *contentResponseWriter) ensureStarted() error {
	if w.stickyErr != nil {
		return w.stickyErr
	}
	if w.started {
		return w.startErr
	}
	w.started = true
	if w.status == 0 {
		w.status = http.StatusOK
	}
	// Keep the original response metadata visible to the plugin. In particular,
	// Content-Encoding is part of its validation contract. Strip stale metadata
	// only after StartResponse accepts the headers and before bytes are written.
	w.startErr = w.session.StartResponse(w.status, w.Header().Clone())
	if w.startErr != nil {
		w.latch(w.startErr)
		return w.startErr
	}
	w.Header().Del("Content-Length")
	w.Header().Del("ETag")
	w.Header().Del("Content-Encoding")
	w.Header().Del("Transfer-Encoding")
	return nil
}

func (w *contentResponseWriter) commitHeader() {
	if w.headerCommitted {
		return
	}
	w.ResponseWriter.WriteHeader(w.Status())
	w.ResponseWriter.WriteHeaderNow()
	w.headerCommitted = true
}

func (w *contentResponseWriter) latch(err error) {
	if w.stickyErr == nil {
		w.stickyErr = err
	}
}

func (w *contentResponseWriter) flushStaging() error {
	if w.staging.Len() == 0 {
		return nil
	}
	w.commitHeader()
	data := w.staging.Bytes()
	n, err := w.ResponseWriter.Write(data)
	w.staging.Reset()
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func (w *contentResponseWriter) Write(p []byte) (int, error) {
	if err := w.ensureStarted(); err != nil {
		return 0, err
	}
	if w.stickyErr != nil {
		return 0, w.stickyErr
	}
	if len(p) == 0 {
		return 0, nil
	}
	w.staging.Reset()
	if err := w.session.WriteResponse(p, &w.staging); err != nil {
		w.latch(err)
		return 0, w.stickyErr
	}
	if err := w.flushStaging(); err != nil {
		w.latch(err)
		return 0, w.stickyErr
	}
	return len(p), nil
}

func (w *contentResponseWriter) WriteString(s string) (int, error) {
	return w.Write([]byte(s))
}

func (w *contentResponseWriter) Status() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

func (w *contentResponseWriter) Size() int {
	return w.ResponseWriter.Size()
}

func (w *contentResponseWriter) Written() bool {
	return w.headerCommitted || w.ResponseWriter.Written()
}

func (w *contentResponseWriter) Flush() {
	if err := w.ensureStarted(); err != nil || w.stickyErr != nil {
		return
	}
	w.staging.Reset()
	if err := w.session.FlushResponse(&w.staging); err != nil {
		w.latch(err)
		return
	}
	if err := w.flushStaging(); err != nil {
		w.latch(err)
		return
	}
	w.commitHeader()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *contentResponseWriter) finish() error {
	if w.finished {
		return w.finishErr
	}
	w.finished = true
	if err := w.ensureStarted(); err != nil {
		w.finishErr = err
		return err
	}
	w.staging.Reset()
	err := w.session.FinishResponse(&w.staging)
	if err != nil {
		w.latch(err)
		w.finishErr = w.stickyErr
		w.staging.Reset()
		return w.finishErr
	}
	if w.stickyErr != nil {
		w.finishErr = w.stickyErr
		w.staging.Reset()
		return w.finishErr
	}
	if err := w.flushStaging(); err != nil {
		w.latch(err)
		w.finishErr = w.stickyErr
		return w.finishErr
	}
	w.commitHeader()
	w.finishErr = nil
	return nil
}

var _ gin.ResponseWriter = (*contentResponseWriter)(nil)
var _ io.Writer = (*contentResponseWriter)(nil)
