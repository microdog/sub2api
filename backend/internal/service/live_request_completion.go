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

// beginForwardAttempt starts the clock of one forward attempt. The tracker in
// ctx shares it, so TTFB and the other telemetry timings stay comparable with
// the FirstTokenMs and Duration the attempt reports.
func beginForwardAttempt(ctx context.Context, account *Account) time.Time {
	start := time.Now()
	if account != nil {
		liverequest.TrackerFromContext(ctx).BeginAttempt(start, account.ID, account.Name)
	}
	return start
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

// ApplyLiveRequestTelemetry copies request-path timing and size measurements
// from the tracker in ctx onto log. Best-effort and nil-safe.
func ApplyLiveRequestTelemetry(ctx context.Context, log *UsageLog) {
	if log == nil {
		return
	}
	tracker := liverequest.TrackerFromContext(ctx)
	if tracker == nil {
		return
	}
	tel := tracker.Telemetry()
	if tel.TTFBMs != nil {
		log.TTFBMs = tel.TTFBMs
	}
	if tel.FirstTextMs != nil {
		log.FirstTextMs = tel.FirstTextMs
	}
	if tel.FirstReasoningMs != nil {
		log.FirstReasoningMs = tel.FirstReasoningMs
	}
	if tel.RequestBytes != nil {
		log.RequestBytes = tel.RequestBytes
	}
	if tel.ResponseBytes != nil {
		log.ResponseBytes = tel.ResponseBytes
	}
	if tel.UpstreamBytes != nil {
		log.UpstreamBytes = tel.UpstreamBytes
	}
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
