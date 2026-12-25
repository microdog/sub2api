package service

import (
	"context"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/liverequest"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
)

const liveRequestCompleteTimeout = 500 * time.Millisecond

// SetLiveRequestStore attaches the shared live-request registry. Completed
// usage records use it to write exact tokens/TTFT into recently finished live
// rows and to calibrate the live bytes-to-tokens estimate. nil disables it.
func (s *GatewayService) SetLiveRequestStore(store *liverequest.Store) {
	if s == nil {
		return
	}
	s.liveRequests = store
}

// SetLiveRequestStore attaches the shared live-request registry (see GatewayService).
func (s *OpenAIGatewayService) SetLiveRequestStore(store *liverequest.Store) {
	if s == nil {
		return
	}
	s.liveRequests = store
}

// CompleteLiveRequestUsage records exact completion values for the live entry
// of this request. Best-effort: never blocks or fails usage recording.
func CompleteLiveRequestUsage(ctx context.Context, store *liverequest.Store, log *UsageLog) {
	if store == nil || log == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), liveRequestCompleteTimeout)
	defer cancel()

	var inputTokens *int
	if total := log.InputTokens + log.CacheCreationTokens + log.CacheReadTokens; total > 0 {
		inputTokens = &total
	}
	_ = store.Complete(cctx, log.RequestID, liveRequestFallbackIDs(ctx), log.Model, log.OutputTokens, inputTokens, log.FirstTokenMs, log.DurationMs)
}

func liveRequestFallbackIDs(ctx context.Context) []string {
	if ctx == nil {
		return nil
	}
	var ids []string
	if clientRequestID, _ := ctx.Value(ctxkey.ClientRequestID).(string); strings.TrimSpace(clientRequestID) != "" {
		ids = append(ids, "client:"+strings.TrimSpace(clientRequestID))
	}
	if requestID, _ := ctx.Value(ctxkey.RequestID).(string); strings.TrimSpace(requestID) != "" {
		ids = append(ids, "local:"+strings.TrimSpace(requestID))
	}
	return ids
}
