package service

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type contentTestServer struct {
	pluginv1.UnimplementedContentPluginServer
	process func(pluginv1.ContentPlugin_ProcessServer) error
}

func (s *contentTestServer) Process(stream pluginv1.ContentPlugin_ProcessServer) error {
	return s.process(stream)
}

func contentSessionTestManager(t *testing.T, handler func(pluginv1.ContentPlugin_ProcessServer) error) (*PluginManager, *pluginRuntime) {
	t.Helper()
	listener := bufconn.Listen(256 * 1024)
	server := grpc.NewServer()
	pluginv1.RegisterContentPluginServer(server, &contentTestServer{process: handler})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///content-test",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	installation := contentTestInstallation(7)
	installation.Bindings[0].Enabled = true
	runtime := &pluginRuntime{installation: installation, content: pluginv1.NewContentPluginClient(conn), done: make(chan struct{})}
	manager := &PluginManager{repo: &contentManagerTestRepo{installations: []*PluginInstallation{installation}}, runtimes: map[int64]*pluginRuntime{7: runtime}}
	manager.contentRoute.Store(&pluginRoute{pluginID: 7, runtime: runtime, rolloutPercent: 100, capability: PluginCapabilityContentProcessor})
	return manager, runtime
}

func contentTestInfo() ContentRequestInfo {
	return ContentRequestInfo{Identity: ContentIdentity{UserID: 11, APIKeyID: 22, GroupID: 33}, Protocol: "chat", Path: "/v1/chat/completions", MaxBodyBytes: 1024 * 1024}
}

func receiveContentTestBody(stream pluginv1.ContentPlugin_ProcessServer) (*pluginv1.ContentRequestStart, []byte, error) {
	first, err := stream.Recv()
	if err != nil {
		return nil, nil, err
	}
	if first.GetStart() == nil {
		return nil, nil, errors.New("missing start")
	}
	var body []byte
	for {
		frame, err := stream.Recv()
		if err != nil {
			return nil, nil, err
		}
		switch value := frame.Frame.(type) {
		case *pluginv1.ContentProcessRequest_BodyChunk:
			if len(value.BodyChunk) > pluginv1.ContentMaxChunkBytes {
				return nil, nil, errors.New("oversized body chunk")
			}
			body = append(body, value.BodyChunk...)
		case *pluginv1.ContentProcessRequest_BodyEnd:
			if !value.BodyEnd {
				return nil, nil, errors.New("missing body end")
			}
			return first.GetStart(), body, nil
		default:
			return nil, nil, errors.New("unexpected request frame")
		}
	}
}

func TestContentSessionPreparationAndFullResponseLifecycle(t *testing.T) {
	requestBody := bytes.Repeat([]byte("s"), pluginv1.ContentMaxChunkBytes+17)
	observed := make(chan error, 1)
	manager, runtime := contentSessionTestManager(t, func(stream pluginv1.ContentPlugin_ProcessServer) error {
		start, body, err := receiveContentTestBody(stream)
		if err != nil {
			return err
		}
		if start.UserId != 11 || start.ApiKeyId != 22 || start.GroupId != 33 || !bytes.Equal(body, requestBody) {
			observed <- errors.New("request identity or body changed")
		} else {
			observed <- nil
		}
		if err := stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_PreparedBodyChunk{PreparedBodyChunk: []byte("masked")}}); err != nil {
			return err
		}
		if err := stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_Decision{Decision: &pluginv1.ContentDecision{Allowed: true}}}); err != nil {
			return err
		}
		for {
			frame, err := stream.Recv()
			if err != nil {
				return err
			}
			var output []byte
			switch value := frame.Frame.(type) {
			case *pluginv1.ContentProcessRequest_ResponseStart:
				if value.ResponseStart.Headers["Authorization"] != nil || value.ResponseStart.Headers["Set-Cookie"] != nil {
					return errors.New("sensitive response headers exposed")
				}
			case *pluginv1.ContentProcessRequest_ResponseChunk:
				if len(value.ResponseChunk) > pluginv1.ContentMaxChunkBytes {
					return errors.New("oversized response chunk")
				}
				output = bytes.ToUpper(value.ResponseChunk)
			case *pluginv1.ContentProcessRequest_ResponseFlush:
				output = []byte("flush")
			case *pluginv1.ContentProcessRequest_ResponseEnd:
				return stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_Finished{Finished: true}})
			default:
				return errors.New("unexpected response phase frame")
			}
			if len(output) > 0 {
				if err := stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_ResponseChunk{ResponseChunk: output}}); err != nil {
					return err
				}
			}
			if err := stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_ResponseAck{ResponseAck: true}}); err != nil {
				return err
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, masked, err := manager.StartContentProcessing(ctx, contentTestInfo(), requestBody)
	require.NoError(t, err)
	defer session.Close()
	require.Equal(t, "masked", string(masked))
	require.NoError(t, <-observed)
	require.EqualValues(t, 1, runtime.inFlight.Load())
	require.NoError(t, session.StartResponse(200, http.Header{"Content-Type": {"application/json"}, "Authorization": {"secret"}, "Set-Cookie": {"secret"}}))
	var response bytes.Buffer
	require.NoError(t, session.WriteResponse(bytes.Repeat([]byte("x"), pluginv1.ContentMaxChunkBytes+3), &response))
	require.NoError(t, session.FlushResponse(&response))
	require.NoError(t, session.FinishResponse(&response))
	assert.Equal(t, strings.Repeat("X", pluginv1.ContentMaxChunkBytes+3)+"flush", response.String())
	assert.Zero(t, runtime.inFlight.Load())
	session.Close()
	assert.Zero(t, runtime.inFlight.Load())
}

func TestContentSessionRequestFailuresAreSafeAndReleaseRuntime(t *testing.T) {
	cases := map[string]struct {
		respond func(pluginv1.ContentPlugin_ProcessServer) error
		reason  string
	}{
		"denied": {
			respond: func(s pluginv1.ContentPlugin_ProcessServer) error {
				return s.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_Decision{Decision: &pluginv1.ContentDecision{StatusCode: 403, ErrorType: "private-value", Message: "private-value"}}})
			},
			reason: "plugin_denied:unknown",
		},
		"plugin 5xx": {
			respond: func(s pluginv1.ContentPlugin_ProcessServer) error {
				return s.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_Decision{Decision: &pluginv1.ContentDecision{StatusCode: 503, ErrorType: "privacy_unavailable", Message: "private-value"}}})
			},
			reason: "plugin_denied:privacy_unavailable",
		},
		"oversized": {
			respond: func(s pluginv1.ContentPlugin_ProcessServer) error {
				return s.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_PreparedBodyChunk{PreparedBodyChunk: make([]byte, pluginv1.ContentMaxChunkBytes+1)}})
			},
			reason: "prepared_invalid",
		},
		"prepared bound": {
			respond: func(s pluginv1.ContentPlugin_ProcessServer) error {
				return s.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_PreparedBodyChunk{PreparedBodyChunk: bytes.Repeat([]byte("m"), 32)}})
			},
			reason: "prepared_invalid",
		},
		"wrong phase": {
			respond: func(s pluginv1.ContentPlugin_ProcessServer) error {
				return s.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_ResponseAck{ResponseAck: true}})
			},
			reason: "protocol",
		},
		"eof": {
			respond: func(pluginv1.ContentPlugin_ProcessServer) error { return nil },
			reason:  "stream_recv:EOF",
		},
		"rpc error": {
			respond: func(pluginv1.ContentPlugin_ProcessServer) error { return status.Error(codes.Internal, "private-value") },
			reason:  "stream_recv:Internal",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			manager, runtime := contentSessionTestManager(t, func(stream pluginv1.ContentPlugin_ProcessServer) error {
				if _, _, err := receiveContentTestBody(stream); err != nil {
					return err
				}
				return tc.respond(stream)
			})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			info := contentTestInfo()
			if name == "prepared bound" {
				info.MaxBodyBytes = 16
			}
			session, body, err := manager.StartContentProcessing(ctx, info, []byte("private-value"))
			require.Error(t, err)
			assert.Nil(t, session)
			assert.Nil(t, body)
			assert.NotContains(t, err.Error(), "private-value")
			assert.Zero(t, runtime.inFlight.Load())
			var safe *ContentProcessingError
			require.ErrorAs(t, err, &safe)
			assert.Equal(t, tc.reason, safe.Reason)
			assert.Equal(t, safe.Message, safe.Error())
			assert.NotContains(t, safe.Error(), safe.Reason)
			assert.NotContains(t, safe.Message, safe.Reason)
			if name == "denied" {
				assert.Equal(t, 403, safe.StatusCode)
			} else {
				assert.Equal(t, 503, safe.StatusCode)
			}
		})
	}
}

func TestContentDecisionErrorUsesStaticMessages(t *testing.T) {
	cases := []struct {
		decision *pluginv1.ContentDecision
		status   int
		kind     string
		message  string
		reason   string
	}{
		{&pluginv1.ContentDecision{StatusCode: 413, ErrorType: "privacy_body_limit", Message: "plugin text"}, 413, "request_too_large", "Request exceeds the content processing body limit", "plugin_denied:privacy_body_limit"},
		{&pluginv1.ContentDecision{StatusCode: 400, ErrorType: "privacy_unsupported_content", Message: "plugin text"}, 400, "unsupported_content_type", "Request is not supported by content processing", "plugin_denied:privacy_unsupported_content"},
		{&pluginv1.ContentDecision{StatusCode: 400, ErrorType: "privacy_policy_blocked", Message: "plugin text"}, 400, "content_policy_violation", "Request blocked by content processing policy", "plugin_denied:privacy_policy_blocked"},
		{&pluginv1.ContentDecision{StatusCode: 403, ErrorType: "private-value", Message: "private-value"}, 403, "content_policy_violation", "Request rejected by content processing policy", "plugin_denied:unknown"},
		{&pluginv1.ContentDecision{StatusCode: 503, ErrorType: "privacy_unavailable", Message: "plugin text"}, 503, "content_processing_unavailable", "Content processing is temporarily unavailable", "plugin_denied:privacy_unavailable"},
	}
	for _, tc := range cases {
		var safe *ContentProcessingError
		require.ErrorAs(t, contentDecisionError(tc.decision), &safe)
		assert.Equal(t, tc.status, safe.StatusCode)
		assert.Equal(t, tc.kind, safe.Type)
		assert.Equal(t, tc.message, safe.Message)
		assert.Equal(t, tc.reason, safe.Reason)
		assert.Equal(t, safe.Message, safe.Error())
		assert.NotContains(t, safe.Error(), "plugin text")
		assert.NotContains(t, safe.Error(), "private-value")
		assert.NotContains(t, safe.Error(), safe.Reason)
		assert.NotContains(t, safe.Message, safe.Reason)
	}
}

func TestContentSessionCancellationInterruptsPreparation(t *testing.T) {
	entered := make(chan struct{})
	manager, runtime := contentSessionTestManager(t, func(stream pluginv1.ContentPlugin_ProcessServer) error {
		if _, _, err := receiveContentTestBody(stream); err != nil {
			return err
		}
		close(entered)
		<-stream.Context().Done()
		return stream.Context().Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := manager.StartContentProcessing(ctx, contentTestInfo(), []byte("{}"))
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("request did not reach plugin")
	}
	cancel()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation did not interrupt preparation")
	}
	assert.Zero(t, runtime.inFlight.Load())
}

func TestContentSessionResponseErrorReleasesRuntime(t *testing.T) {
	manager, runtime := contentSessionTestManager(t, func(stream pluginv1.ContentPlugin_ProcessServer) error {
		if _, _, err := receiveContentTestBody(stream); err != nil {
			return err
		}
		if err := stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_Decision{Decision: &pluginv1.ContentDecision{Allowed: true}}}); err != nil {
			return err
		}
		if _, err := stream.Recv(); err != nil {
			return err
		}
		return status.Error(codes.Internal, "private-response")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	session, _, err := manager.StartContentProcessing(ctx, contentTestInfo(), []byte("{}"))
	require.NoError(t, err)
	err = session.StartResponse(200, nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "private-response")
	var safe *ContentProcessingError
	require.ErrorAs(t, err, &safe)
	assert.Equal(t, "stream_recv:Internal", safe.Reason)
	session.Close()
	assert.Zero(t, runtime.inFlight.Load())
}

type contentShortWriter struct{}

func (contentShortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestContentSessionShortResponseWriteCancelsStream(t *testing.T) {
	manager, runtime := contentSessionTestManager(t, func(stream pluginv1.ContentPlugin_ProcessServer) error {
		if _, _, err := receiveContentTestBody(stream); err != nil {
			return err
		}
		if err := stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_Decision{Decision: &pluginv1.ContentDecision{Allowed: true}}}); err != nil {
			return err
		}
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if err := stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_ResponseAck{ResponseAck: true}}); err != nil {
			return err
		}
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if err := stream.Send(&pluginv1.ContentProcessResponse{Frame: &pluginv1.ContentProcessResponse_ResponseChunk{ResponseChunk: []byte("response")}}); err != nil {
			return err
		}
		<-stream.Context().Done()
		return stream.Context().Err()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	session, _, err := manager.StartContentProcessing(ctx, contentTestInfo(), []byte("{}"))
	require.NoError(t, err)
	defer session.Close()
	require.NoError(t, session.StartResponse(200, nil))
	err = session.WriteResponse([]byte("upstream"), contentShortWriter{})
	require.Error(t, err)
	var safe *ContentProcessingError
	require.ErrorAs(t, err, &safe)
	assert.Equal(t, "response_write", safe.Reason)
	assert.Zero(t, runtime.inFlight.Load())
}

func TestContentSessionUnavailableFailsClosedAndDisabledPreservesBody(t *testing.T) {
	body := []byte("unchanged")
	repo := &contentManagerTestRepo{}
	manager := &PluginManager{repo: repo}
	session, got, err := manager.StartContentProcessing(context.Background(), contentTestInfo(), body)
	require.NoError(t, err)
	assert.Nil(t, session)
	assert.Same(t, &body[0], &got[0])
	assert.False(t, manager.ContentProcessingEnabled())
	installation := contentTestInstallation(7)
	installation.Bindings[0].Enabled = true
	repo.installations = []*PluginInstallation{installation}
	manager.contentRoute.Store(&pluginRoute{unavailable: "private-value", rolloutPercent: 0})
	assert.True(t, manager.ContentProcessingEnabled())
	session, got, err = manager.StartContentProcessing(context.Background(), contentTestInfo(), body)
	require.Error(t, err)
	assert.Nil(t, session)
	assert.Nil(t, got)
	assert.NotContains(t, err.Error(), "private-value")
	var safe *ContentProcessingError
	require.ErrorAs(t, err, &safe)
	assert.Equal(t, "route_unavailable", safe.Reason)
}
