package plugin

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// maxRequestBytes matches the masking engine's own request limit, so a body is
// rejected for one reason at one size rather than failing later in MaskJSON.
// Attachments are forwarded unchanged, so inline images count toward the body.
const maxRequestBytes = 32 << 20

var errFrame = status.Error(codes.InvalidArgument, "Invalid privacy masking frame sequence")
var errResponse = status.Error(codes.Unavailable, "Privacy response processing failed")

func (s *Server) Process(stream pluginv1.ContentPlugin_ProcessServer) (resultErr error) {
	select {
	case s.sessions <- struct{}{}:
		defer func() { <-s.sessions }()
	default:
		s.failed.Add(1)
		s.logger.Warn("privacy_process_failed", "reason", "session_limit")
		return status.Error(codes.ResourceExhausted, "Privacy masking session limit reached")
	}
	s.active.Add(1)
	defer func() {
		s.active.Add(-1)
		if resultErr == nil {
			return
		}
		if status.Code(resultErr) == codes.Canceled {
			// The host cancels the stream when the client disconnects or closes
			// the connection after the terminal event. That is the client's
			// outcome, not a plugin failure.
			s.canceled.Add(1)
			s.logger.Info("privacy_process_canceled", "reason", "stream_closed")
			return
		}
		s.failed.Add(1)
		s.logger.Warn("privacy_process_failed", "reason", "stream_error", "error_code", status.Code(resultErr).String())
	}()
	frame, err := stream.Recv()
	if err != nil {
		return receiveError(stream.Context(), err)
	}
	start := frame.GetStart()
	if start == nil || start.UserId <= 0 || start.ApiKeyId <= 0 || start.GroupId < 0 || start.MaxBodyBytes <= 0 {
		s.logger.Warn("privacy_request_failed", "reason", "invalid_start")
		return errFrame
	}
	config := s.config.Load()
	if config == nil {
		return s.deny(stream, "config_missing", 503, "privacy_unavailable", "Save plugin configuration before enabling privacy masking", nil)
	}
	store, scopeKey, err := newMappingStore(stream.Context(), s.hostClient(), config, start)
	if err != nil {
		return s.deny(stream, "storage_unavailable", 503, "privacy_unavailable", "Privacy mapping storage is unavailable", nil)
	}
	limit := min(start.MaxBodyBytes, int64(maxRequestBytes))
	var body []byte
	for {
		frame, err = stream.Recv()
		if err != nil {
			return receiveError(stream.Context(), err)
		}
		switch part := frame.Frame.(type) {
		case *pluginv1.ContentProcessRequest_BodyChunk:
			if len(part.BodyChunk) > pluginv1.ContentMaxChunkBytes || int64(len(body))+int64(len(part.BodyChunk)) > limit {
				return s.deny(stream, "body_limit", 413, "privacy_body_limit", "Text privacy processing body limit exceeded", nil)
			}
			body = append(body, part.BodyChunk...)
		case *pluginv1.ContentProcessRequest_BodyEnd:
			if !part.BodyEnd {
				s.logger.Warn("privacy_request_failed", "reason", "invalid_frame")
				return errFrame
			}
			return s.prepareResponse(stream, start, config, store, scopeKey, body)
		default:
			s.logger.Warn("privacy_request_failed", "reason", "invalid_frame")
			return errFrame
		}
	}
}

func (s *Server) prepareResponse(stream pluginv1.ContentPlugin_ProcessServer, start *pluginv1.ContentRequestStart, config *settings, store *mappingStore, scopeKey, body []byte) error {
	engine, err := masking.NewEngineWithPlaceholderTag(scopeKey, nil, config.config.placeholderTag())
	if err != nil {
		return s.deny(stream, "engine_unavailable", 503, "privacy_unavailable", "Privacy engine is unavailable", nil)
	}
	if note := config.note; note != "" {
		if err := engine.SetPlaceholderNote(note); err != nil {
			return s.deny(stream, "engine_unavailable", 503, "privacy_unavailable", "Privacy engine is unavailable", nil)
		}
	}
	engine.SetResolver(store.resolve)
	engine.SetTurnStore(turnStore{store, s.logger})
	if config.config.CacheMode != "off" {
		engine.SetRuleCache(s.rules)
	}
	if config.config.Inference != nil {
		engine.SetDetector(func(texts []string) ([][]masking.Detection, error) {
			detections, err := config.detect(stream.Context(), texts, store)
			if err != nil {
				s.logInferenceFailure(stream.Context(), "request", err)
			}
			return detections, err
		})
	}
	masked, err := engine.MaskJSON(body, start.Protocol, config.config.Policy)
	if errors.Is(err, errStore) {
		return s.deny(stream, "storage_unavailable", 503, "privacy_unavailable", "Privacy mapping storage is unavailable", nil)
	}
	if errors.Is(err, masking.ErrDetection) {
		return s.deny(stream, "inference_unavailable", 503, "privacy_unavailable", "Privacy model inference is unavailable", nil)
	}
	if err != nil {
		return s.deny(stream, "unsupported_content", 400, "privacy_unsupported_content", "Text privacy processing requires a supported bounded JSON request without unsupported attachments", nil, "detail", err.Error())
	}
	hits := contentHits(masked.Hits)
	for _, hit := range hits {
		s.hits.Add(hit.Count)
	}
	if masked.Blocked {
		s.blocked.Add(1)
		return s.deny(stream, "policy_blocked", 400, "privacy_policy_blocked", "Request blocked by the configured text privacy policy", hits)
	}
	if err := store.persist(engine.Mappings()); err != nil {
		return s.deny(stream, "storage_unavailable", 503, "privacy_unavailable", "Privacy mapping storage is unavailable", hits)
	}
	for len(masked.Body) > 0 {
		count := min(len(masked.Body), pluginv1.ContentMaxChunkBytes)
		if err := stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_PreparedBodyChunk{PreparedBodyChunk: masked.Body[:count]}}); err != nil {
			return receiveError(stream.Context(), err)
		}
		masked.Body = masked.Body[count:]
	}
	if err := stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_Decision{Decision: &pluginv1.ContentDecision{Allowed: true, Hits: hits}}}); err != nil {
		return receiveError(stream.Context(), err)
	}
	return s.processResponse(stream, engine)
}

func (s *Server) processResponse(stream pluginv1.ContentPlugin_ProcessServer, engine *masking.Engine) error {
	frame, err := stream.Recv()
	if err != nil {
		return receiveError(stream.Context(), err)
	}
	start := frame.GetResponseStart()
	if start == nil || start.StatusCode < 100 || start.StatusCode > 599 {
		s.logger.Warn("privacy_response_failed", "reason", "invalid_start")
		return errFrame
	}
	destination := &responseDestination{stream: stream, headers: make(http.Header)}
	for name, values := range start.Headers {
		if values != nil {
			destination.headers[http.CanonicalHeaderKey(name)] = append([]string(nil), values.Values...)
		}
	}
	encoding := strings.TrimSpace(destination.headers.Get("Content-Encoding"))
	if encoding != "" && !strings.EqualFold(encoding, "identity") {
		s.logger.Warn("privacy_response_failed", "reason", "unsupported_content_encoding", "content_encoding", logHeaderValue(encoding))
		return errResponse
	}
	contentType := destination.headers.Get("Content-Type")
	if contentType != "" {
		mediaType, _, parseErr := mime.ParseMediaType(contentType)
		if parseErr != nil {
			s.logger.Warn("privacy_response_failed", "reason", "invalid_content_type", "content_type", logHeaderValue(contentType))
			return errResponse
		}
		if mediaType != "application/json" && mediaType != "text/event-stream" && !strings.HasSuffix(mediaType, "+json") {
			s.logger.Warn("privacy_response_failed", "reason", "unsupported_content_type", "content_type", logHeaderValue(contentType))
			return errResponse
		}
	}
	writer := engine.NewResponseWriter(destination)
	if err := sendAck(stream); err != nil {
		return err
	}
	for {
		frame, err = stream.Recv()
		if err != nil {
			return receiveError(stream.Context(), err)
		}
		switch part := frame.Frame.(type) {
		case *pluginv1.ContentProcessRequest_ResponseChunk:
			if len(part.ResponseChunk) > pluginv1.ContentMaxChunkBytes {
				s.logger.Warn("privacy_response_failed", "reason", "invalid_frame", "chunk_bytes", len(part.ResponseChunk))
				return errFrame
			}
			if _, err := writer.Write(part.ResponseChunk); err != nil {
				s.logger.Warn("privacy_response_failed", "reason", "response_write", "detail", err.Error(), "chunk_bytes", len(part.ResponseChunk))
				return errResponse
			}
		case *pluginv1.ContentProcessRequest_ResponseFlush:
			if !part.ResponseFlush {
				s.logger.Warn("privacy_response_failed", "reason", "invalid_frame")
				return errFrame
			}
			writer.Flush()
			if destination.err != nil {
				s.logger.Warn("privacy_response_failed", "reason", "response_flush", "error_code", status.Code(destination.err).String())
				return errResponse
			}
		case *pluginv1.ContentProcessRequest_ResponseEnd:
			if !part.ResponseEnd {
				s.logger.Warn("privacy_response_failed", "reason", "invalid_frame")
				return errFrame
			}
			if err := writer.Finish(); err != nil {
				s.logger.Warn("privacy_response_failed", "reason", "response_finish", "detail", err.Error())
				return errResponse
			}
			s.unresolved.Add(int64(writer.Unresolved()))
			if parts := writer.Degraded(); parts > 0 {
				s.logger.Warn("privacy_response_degraded", "parts", parts)
			}
			s.completed.Add(1)
			return stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_Finished{Finished: true}})
		default:
			s.logger.Warn("privacy_response_failed", "reason", "invalid_frame")
			return errFrame
		}
		if err := sendAck(stream); err != nil {
			return err
		}
	}
}

const maxInferenceLogDetail = 300

// logInferenceFailure records why model detection failed without request or
// response content. Detail is the typed cause, bounded and single-line.
func (s *Server) logInferenceFailure(ctx context.Context, source string, err error) {
	reason, detail := "unknown", ""
	var typed *detectError
	switch {
	case errors.As(err, &typed):
		reason = typed.reason
		if typed.cause != nil {
			detail = safeLogDetail(typed.cause.Error())
		}
	case errors.Is(err, context.DeadlineExceeded):
		reason = "timeout"
	case errors.Is(err, context.Canceled):
		reason = "canceled"
	default:
		if ctx != nil {
			switch {
			case errors.Is(ctx.Err(), context.DeadlineExceeded):
				reason = "timeout"
			case errors.Is(ctx.Err(), context.Canceled):
				reason = "canceled"
			}
		}
	}
	attrs := []any{"reason", reason}
	if detail != "" {
		attrs = append(attrs, "detail", detail)
	}
	attrs = append(attrs, "source", source)
	s.logger.Warn("privacy_inference_failed", attrs...)
}

func safeLogDetail(text string) string {
	var b strings.Builder
	for _, r := range text {
		if unicode.IsControl(r) {
			r = ' '
		}
		width := utf8.RuneLen(r)
		if width < 0 {
			width = utf8.RuneLen(utf8.RuneError)
		}
		if b.Len()+width > maxInferenceLogDetail {
			break
		}
		_, _ = b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// deny records a safe, content-free diagnostic for a rejected request and
// counts internal failures once. Policy blocks and client errors are not
// counted as failures.
func (s *Server) deny(stream pluginv1.ContentPlugin_ProcessServer, reason string, code int32, kind, message string, hits []*pluginv1.ContentHit, extra ...any) error {
	attrs := append([]any{"reason", reason, "status", code, "error_type", kind, "hits", len(hits)}, extra...)
	if code >= 500 {
		s.failed.Add(1)
		s.logger.Warn("privacy_request_denied", attrs...)
	} else {
		s.logger.Info("privacy_request_denied", attrs...)
	}
	return sendDenied(stream, code, kind, message, hits)
}

func sendDenied(stream pluginv1.ContentPlugin_ProcessServer, code int32, kind, message string, hits []*pluginv1.ContentHit) error {
	return stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_Decision{Decision: &pluginv1.ContentDecision{
		StatusCode: code, ErrorType: kind, Message: message, Hits: hits,
	}}})
}

func sendAck(stream pluginv1.ContentPlugin_ProcessServer) error {
	return stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_ResponseAck{ResponseAck: true}})
}

func receiveError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return status.FromContextError(ctx.Err()).Err()
	}
	if errors.Is(err, io.EOF) {
		return status.Error(codes.Canceled, "Privacy processing stream closed before completion")
	}
	return status.Error(codes.Unavailable, "Privacy processing stream is unavailable")
}

type responseDestination struct {
	stream  pluginv1.ContentPlugin_ProcessServer
	headers http.Header
	err     error
}

func (w *responseDestination) Header() http.Header { return w.headers }
func (w *responseDestination) WriteHeader(int)     {}
func (w *responseDestination) Flush()              {}
func (w *responseDestination) Write(body []byte) (int, error) {
	written := 0
	for len(body) > 0 {
		count := min(len(body), pluginv1.ContentMaxChunkBytes)
		if err := w.stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_ResponseChunk{ResponseChunk: body[:count]}}); err != nil {
			w.err = err
			return written, err
		}
		written += count
		body = body[count:]
	}
	return written, nil
}

const maxLoggedHeaderValue = 128

func logHeaderValue(value string) string {
	if len(value) > maxLoggedHeaderValue {
		return value[:maxLoggedHeaderValue] + "…"
	}
	return value
}
