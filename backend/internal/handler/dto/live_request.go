package dto

import (
	"time"

	"github.com/Wei-Shaw/sub2api/internal/liverequest"
)

// LiveRequestItem is one in-flight or recently finished gateway request shown
// on the usage pages. Live rows carry estimated output tokens and tok/s; rows
// finished within the registry retention window carry exact values.
type LiveRequestItem struct {
	RequestID       string   `json:"request_id"`
	UserID          int64    `json:"user_id"`
	UserName        string   `json:"user_name"`
	APIKeyID        int64    `json:"api_key_id"`
	APIKeyName      string   `json:"api_key_name"`
	GroupID         *int64   `json:"group_id"`
	GroupName       string   `json:"group_name"`
	Model           string   `json:"model"`
	ReasoningEffort string   `json:"reasoning_effort"`
	RequestType     string   `json:"request_type"`
	Stream          bool     `json:"stream"`
	Endpoint        string   `json:"endpoint"`
	StartedAt       string   `json:"started_at"`
	DurationMs      int64    `json:"duration_ms"`
	FirstTokenMs    *int     `json:"first_token_ms"`
	InputTokens     *int     `json:"input_tokens"`
	OutputTokens    *int     `json:"output_tokens"`
	EstOutputTokens int      `json:"est_output_tokens"`
	OutputTPS       *float64 `json:"output_tps"`
	Failed          bool     `json:"failed"`

	// Set only by BuildAdminLiveRequests.
	AccountID   int64  `json:"account_id,omitempty"`
	AccountName string `json:"account_name,omitempty"`
}

// LiveRequestsResponse separates in-flight rows from the short recently
// finished list so the UI can render them in two sections.
type LiveRequestsResponse struct {
	Live         []LiveRequestItem `json:"live"`
	Recent       []LiveRequestItem `json:"recent"`
	ServerTimeMs int64             `json:"server_time_ms"`
}

const (
	liveRateMinElapsedMs = 2000
	liveRateMaxTPS       = 10000
)

// BuildLiveRequests converts registry entries into the response payload,
// computing live duration and tok/s at read time.
func BuildLiveRequests(live, recent []liverequest.Entry, now time.Time) LiveRequestsResponse {
	nowMs := now.UnixMilli()
	resp := LiveRequestsResponse{
		Live:         make([]LiveRequestItem, 0, len(live)),
		Recent:       make([]LiveRequestItem, 0, len(recent)),
		ServerTimeMs: nowMs,
	}
	for i := range live {
		resp.Live = append(resp.Live, LiveRequestItemFromEntry(live[i], nowMs))
	}
	for i := range recent {
		resp.Recent = append(resp.Recent, LiveRequestItemFromEntry(recent[i], nowMs))
	}
	return resp
}

// BuildAdminLiveRequests is BuildLiveRequests plus the upstream account of each
// request, which must not reach the user endpoint.
func BuildAdminLiveRequests(live, recent []liverequest.Entry, now time.Time) LiveRequestsResponse {
	resp := BuildLiveRequests(live, recent, now)
	for i := range live {
		resp.Live[i].AccountID, resp.Live[i].AccountName = live[i].AccountID, live[i].AccountName
	}
	for i := range recent {
		resp.Recent[i].AccountID, resp.Recent[i].AccountName = recent[i].AccountID, recent[i].AccountName
	}
	return resp
}

// LiveRequestItemFromEntry builds one item; nowMs is the read time in epoch ms.
func LiveRequestItemFromEntry(e liverequest.Entry, nowMs int64) LiveRequestItem {
	item := LiveRequestItem{
		RequestID:       e.RequestID,
		UserID:          e.UserID,
		UserName:        e.UserName,
		APIKeyID:        e.APIKeyID,
		APIKeyName:      e.APIKeyName,
		GroupID:         e.GroupID,
		GroupName:       e.GroupName,
		Model:           e.Model,
		ReasoningEffort: e.ReasoningEffort,
		RequestType:     e.RequestType,
		Stream:          e.Stream,
		Endpoint:        e.Endpoint,
		StartedAt:       time.UnixMilli(e.StartedAtMs).UTC().Format(time.RFC3339),
		FirstTokenMs:    e.FirstTokenMs,
		InputTokens:     e.InputTokens,
		EstOutputTokens: e.EstOutputTokens,
		Failed:          e.Failed,
	}
	if e.Done {
		item.OutputTokens = e.OutputTokens
		item.DurationMs = doneDurationMs(e)
		if e.OutputTokens != nil && *e.OutputTokens > 0 && item.DurationMs > 0 {
			tps := float64(*e.OutputTokens) * 1000 / float64(item.DurationMs)
			item.OutputTPS = &tps
		}
		return item
	}
	item.DurationMs = nowMs - e.StartedAtMs
	if item.DurationMs < 0 {
		item.DurationMs = 0
	}
	if e.EstOutputTokens > 0 && item.DurationMs >= liveRateMinElapsedMs {
		tps := float64(e.EstOutputTokens) * 1000 / float64(item.DurationMs)
		if tps <= liveRateMaxTPS {
			item.OutputTPS = &tps
		}
	}
	return item
}

func doneDurationMs(e liverequest.Entry) int64 {
	if e.DurationMs != nil {
		return int64(*e.DurationMs)
	}
	if e.FinishedAtMs > 0 && e.FinishedAtMs >= e.StartedAtMs {
		return e.FinishedAtMs - e.StartedAtMs
	}
	return 0
}
