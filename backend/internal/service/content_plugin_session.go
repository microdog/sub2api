package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"

	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ContentIdentity contains only identity established by gateway authentication.
type ContentIdentity struct {
	UserID   int64
	APIKeyID int64
	GroupID  int64
}

type ContentRequestInfo struct {
	Identity     ContentIdentity
	Protocol     string
	Path         string
	MaxBodyBytes int64
}

// ContentProcessingError is safe to return through the gateway error envelope.
type ContentProcessingError struct {
	StatusCode int
	Type       string
	Message    string
	// Reason is an internal, content-free diagnostic code logged by the gateway.
	// It is never sent to clients and Error() intentionally excludes it.
	Reason string
}

func (e *ContentProcessingError) Error() string { return e.Message }

func contentUnavailableError(reason string) error {
	return &ContentProcessingError{
		StatusCode: http.StatusServiceUnavailable,
		Type:       "content_processing_unavailable",
		Message:    "Content processing is temporarily unavailable",
		Reason:     reason,
	}
}

// grpcFailureReason appends a bounded gRPC status code (or EOF) to a static
// prefix without ever including the raw error message.
func grpcFailureReason(prefix string, err error) string {
	if err == nil {
		return prefix
	}
	if errors.Is(err, io.EOF) {
		return prefix + ":EOF"
	}
	if st, ok := status.FromError(err); ok && st != nil && st.Code() != codes.OK {
		return prefix + ":" + st.Code().String()
	}
	if code := status.Code(err); code != codes.OK && code != codes.Unknown {
		return prefix + ":" + code.String()
	}
	return prefix
}

// ContentSession owns one runtime generation until response completion or close.
// Response methods serialize stream exchanges. Close also interrupts a blocked RPC.
type ContentSession struct {
	mu          sync.Mutex
	stream      pluginv1.ContentPlugin_ProcessClient
	ctx         context.Context
	cancel      context.CancelFunc
	runtime     *pluginRuntime
	releaseOnce sync.Once
	maxBytes    int64
	started     bool
	finished    bool
}

func (m *PluginManager) ContentProcessingEnabled() bool {
	return m != nil && m.contentRoute.Load() != nil
}

// ContentAdmission binds the authenticated identity to one policy generation.
// Later configuration and group changes apply only to subsequent admissions.
type ContentAdmission struct {
	manager  *PluginManager
	ctx      context.Context
	route    *pluginRoute
	identity ContentIdentity
}

func (m *PluginManager) ContentAdmission(ctx context.Context, identity ContentIdentity) (*ContentAdmission, error) {
	if m == nil {
		return nil, nil
	}
	installation, err := m.contentAdmissionSnapshot(ctx, identity)
	if err != nil {
		return nil, err
	}
	if installation == nil {
		return nil, nil
	}
	route := m.contentRoute.Load()
	if route == nil || route.runtime == nil || route.runtime.content == nil || route.runtime.draining.Load() ||
		route.pluginID != installation.ID || route.rolloutPercent != 100 ||
		!samePluginPackage(route.runtime.installation, installation) ||
		route.runtime.installation.ConfigEncrypted != installation.ConfigEncrypted {
		return nil, contentUnavailableError("route_unavailable")
	}
	return &ContentAdmission{manager: m, ctx: ctx, route: route, identity: identity}, nil
}

func (m *PluginManager) StartContentProcessing(ctx context.Context, info ContentRequestInfo, body []byte) (*ContentSession, []byte, error) {
	admission, err := m.ContentAdmission(ctx, info.Identity)
	if err != nil {
		return nil, nil, err
	}
	if admission == nil {
		return nil, body, nil
	}
	return admission.Start(info, body)
}

func (a *ContentAdmission) Start(info ContentRequestInfo, body []byte) (*ContentSession, []byte, error) {
	if a == nil || a.identity != info.Identity || a.manager == nil || a.route == nil || a.route.runtime == nil ||
		a.manager.contentRoute.Load() != a.route {
		return nil, nil, contentUnavailableError("route_unavailable")
	}
	if !a.route.runtime.beginRequest() {
		return nil, nil, contentUnavailableError("session_limit")
	}
	route := a.route
	if a.manager.contentRoute.Load() != route {
		route.runtime.finishRequest()
		return nil, nil, contentUnavailableError("route_unavailable")
	}
	streamCtx, cancel := context.WithCancel(a.ctx)
	session := &ContentSession{ctx: streamCtx, cancel: cancel, runtime: route.runtime, maxBytes: info.MaxBodyBytes}
	// Cancellation releases the session even when its owner is blocked outside
	// this package. Closing a session cancels and unregisters this callback too.
	context.AfterFunc(streamCtx, session.Close)
	if info.MaxBodyBytes <= 0 || int64(len(body)) > info.MaxBodyBytes ||
		info.Identity.UserID <= 0 || info.Identity.APIKeyID <= 0 || info.Identity.GroupID < 0 ||
		len(info.Protocol) == 0 || len(info.Protocol) > 64 || len(info.Path) > 4096 {
		session.Close()
		return nil, nil, &ContentProcessingError{StatusCode: http.StatusBadRequest, Type: "invalid_request_error", Message: "Content processing request is invalid", Reason: "invalid_request"}
	}
	stream, err := route.runtime.content.Process(streamCtx, grpc.MaxCallRecvMsgSize(pluginv1.ContentMaxChunkBytes+4096))
	if err != nil {
		session.Close()
		return nil, nil, contentUnavailableError(grpcFailureReason("stream_open", err))
	}
	session.stream = stream
	// Send and receive concurrently so prepared output cannot deadlock an upload
	// against gRPC flow control. The allowed decision is committed only after the
	// entire upload, including body_end, has completed successfully.
	sent := make(chan error, 1)
	go func() {
		err := stream.Send(&pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_Start{Start: &pluginv1.ContentRequestStart{
			UserId: info.Identity.UserID, ApiKeyId: info.Identity.APIKeyID, GroupId: info.Identity.GroupID,
			Protocol: info.Protocol, Path: info.Path, MaxBodyBytes: info.MaxBodyBytes,
		}}})
		for len(body) > 0 && err == nil {
			chunkSize := min(len(body), pluginv1.ContentMaxChunkBytes)
			err = stream.Send(&pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_BodyChunk{BodyChunk: body[:chunkSize]}})
			body = body[chunkSize:]
		}
		if err == nil {
			err = stream.Send(&pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_BodyEnd{BodyEnd: true}})
		}
		if err != nil {
			cancel()
		}
		sent <- err
	}()
	prepared, err := session.prepareRequest()
	if err != nil {
		session.Close()
		<-sent
		return nil, nil, err
	}
	if err := <-sent; err != nil {
		session.Close()
		return nil, nil, contentUnavailableError(grpcFailureReason("stream_send", err))
	}
	if streamCtx.Err() != nil {
		session.Close()
		return nil, nil, contentUnavailableError("stream_closed")
	}
	return session, prepared, nil
}

func (s *ContentSession) prepareRequest() ([]byte, error) {
	var prepared []byte
	for {
		frame, err := s.stream.Recv()
		if err != nil {
			return nil, contentUnavailableError(grpcFailureReason("stream_recv", err))
		}
		if frame == nil {
			return nil, contentUnavailableError("protocol")
		}
		switch value := frame.Frame.(type) {
		case *pluginv1.ContentProcessResponse_PreparedBodyChunk:
			if len(value.PreparedBodyChunk) == 0 || len(value.PreparedBodyChunk) > pluginv1.ContentMaxChunkBytes ||
				int64(len(value.PreparedBodyChunk)) > s.maxBytes-int64(len(prepared)) {
				return nil, contentUnavailableError("prepared_invalid")
			}
			prepared = append(prepared, value.PreparedBodyChunk...)
		case *pluginv1.ContentProcessResponse_Decision:
			if value.Decision == nil {
				return nil, contentUnavailableError("protocol")
			}
			if !value.Decision.Allowed {
				return nil, contentDecisionError(value.Decision)
			}
			return prepared, nil
		default:
			return nil, contentUnavailableError("protocol")
		}
	}
}

func contentDecisionReason(errorType string) string {
	if len(errorType) == 0 || len(errorType) > 64 {
		return "plugin_denied:unknown"
	}
	for i := range len(errorType) {
		c := errorType[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return "plugin_denied:unknown"
		}
	}
	return "plugin_denied:" + errorType
}

func contentDecisionError(decision *pluginv1.ContentDecision) error {
	reason := contentDecisionReason(decision.ErrorType)
	statusCode := int(decision.StatusCode)
	if statusCode < 400 || statusCode > 499 {
		return contentUnavailableError(reason)
	}
	errorType := "content_policy_violation"
	message := "Request rejected by content processing policy"
	// The plugin's free-text message is never echoed; known kinds get a static
	// host-side description instead.
	switch decision.ErrorType {
	case "invalid_request_error", "request_too_large", "unsupported_content_type", "content_policy_violation":
		errorType = decision.ErrorType
	case "privacy_body_limit":
		errorType = "request_too_large"
		message = "Request exceeds the content processing body limit"
	case "privacy_unsupported_content":
		errorType = "unsupported_content_type"
		message = "Request is not supported by content processing"
	case "privacy_policy_blocked":
		message = "Request blocked by content processing policy"
	}
	return &ContentProcessingError{StatusCode: statusCode, Type: errorType, Message: message, Reason: reason}
}

func (s *ContentSession) StartResponse(status int, headers http.Header) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.finished || s.ctx.Err() != nil || status < 100 || status > 599 {
		if s.ctx.Err() != nil {
			return s.fail("stream_closed")
		}
		return s.fail("response_invalid")
	}
	// Response metadata is limited to fields required to interpret content.
	safeHeaders := make(http.Header)
	for _, key := range []string{"Content-Type", "Content-Encoding"} {
		values := headers.Values(key)
		if len(values) > 1 {
			return s.fail("response_invalid")
		}
		if len(values) == 1 {
			if len(values[0]) > 1024 {
				return s.fail("response_invalid")
			}
			safeHeaders.Set(key, values[0])
		}
	}
	if err := s.stream.Send(&pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_ResponseStart{ResponseStart: &pluginv1.ContentResponseStart{
		StatusCode: int32(status), Headers: headersToPlugin(safeHeaders),
	}}}); err != nil {
		return s.fail(grpcFailureReason("stream_send", err))
	}
	if err := s.receiveResponse(nil, false); err != nil {
		return err
	}
	s.started = true
	return nil
}

func (s *ContentSession) WriteResponse(p []byte, dst io.Writer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started || s.finished || s.ctx.Err() != nil {
		if s.ctx.Err() != nil {
			return s.fail("stream_closed")
		}
		return s.fail("response_invalid")
	}
	for len(p) > 0 {
		chunkSize := min(len(p), pluginv1.ContentMaxChunkBytes)
		if err := s.stream.Send(&pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_ResponseChunk{ResponseChunk: p[:chunkSize]}}); err != nil {
			return s.fail(grpcFailureReason("stream_send", err))
		}
		if err := s.receiveResponse(dst, false); err != nil {
			return err
		}
		p = p[chunkSize:]
	}
	return nil
}

func (s *ContentSession) FlushResponse(dst io.Writer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started || s.finished || s.ctx.Err() != nil {
		if s.ctx.Err() != nil {
			return s.fail("stream_closed")
		}
		return s.fail("response_invalid")
	}
	if err := s.stream.Send(&pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_ResponseFlush{ResponseFlush: true}}); err != nil {
		return s.fail(grpcFailureReason("stream_send", err))
	}
	return s.receiveResponse(dst, false)
}

func (s *ContentSession) FinishResponse(dst io.Writer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started || s.finished || s.ctx.Err() != nil {
		if s.ctx.Err() != nil {
			return s.fail("stream_closed")
		}
		return s.fail("response_invalid")
	}
	if err := s.stream.Send(&pluginv1.ContentProcessRequest{Frame: &pluginv1.ContentProcessRequest_ResponseEnd{ResponseEnd: true}}); err != nil {
		return s.fail(grpcFailureReason("stream_send", err))
	}
	if err := s.receiveResponse(dst, true); err != nil {
		return err
	}
	s.finished = true
	s.Close()
	return nil
}

func (s *ContentSession) receiveResponse(dst io.Writer, final bool) error {
	var received int64
	for {
		frame, err := s.stream.Recv()
		if err != nil {
			return s.fail(grpcFailureReason("stream_recv", err))
		}
		if frame == nil {
			return s.fail("protocol")
		}
		if s.ctx.Err() != nil {
			return s.fail("stream_closed")
		}
		switch value := frame.Frame.(type) {
		case *pluginv1.ContentProcessResponse_ResponseChunk:
			chunk := value.ResponseChunk
			if dst == nil || len(chunk) == 0 || len(chunk) > pluginv1.ContentMaxChunkBytes || int64(len(chunk)) > s.maxBytes-received {
				return s.fail("response_invalid")
			}
			received += int64(len(chunk))
			n, err := dst.Write(chunk)
			if err != nil || n != len(chunk) {
				return s.fail("response_write")
			}
		case *pluginv1.ContentProcessResponse_ResponseAck:
			if final || !value.ResponseAck {
				return s.fail("protocol")
			}
			return nil
		case *pluginv1.ContentProcessResponse_Finished:
			if !final || !value.Finished {
				return s.fail("protocol")
			}
			return nil
		default:
			return s.fail("protocol")
		}
	}
}

func (s *ContentSession) fail(reason string) error {
	s.Close()
	return contentUnavailableError(reason)
}

func (s *ContentSession) Close() {
	if s == nil {
		return
	}
	s.releaseOnce.Do(func() {
		s.cancel()
		s.runtime.finishRequest()
	})
}
