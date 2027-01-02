package remote

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

const maxFailureDetail = 300

// Handler serves a warmed scanner. Its owner drains HTTP requests before
// closing the scanner. Only the model holds scoped, expiring window predictions.
type Handler struct {
	scanner    inference.Scanner
	auth       [sha256.Size]byte
	device     string
	generation string
	models     []string
	admission  chan struct{}
	draining   atomic.Bool
}

// NewHandler accepts a scanner whose selected models have already been loaded
// and warmed. Native provider validation belongs to detectors.Open at startup.
func NewHandler(scanner inference.Scanner, token, device string, models []string) (*Handler, error) {
	if scanner == nil || !validToken(token) || (device != "cpu" && device != "nvidia" && device != "intel") || inference.ValidateModels(models) != nil {
		return nil, errSettings
	}
	return &Handler{
		scanner:    scanner,
		auth:       authorizationHash(token),
		device:     device,
		generation: inference.Generation(device),
		models:     append([]string(nil), models...),
		admission:  make(chan struct{}, maxConcurrent),
	}, nil
}

// Drain removes readiness and prevents new inference admission.
func (h *Handler) Drain() {
	h.draining.Store(true)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	switch r.URL.Path {
	case "/healthz":
		if r.Method != http.MethodGet {
			writeFailure(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Status string `json:"status"`
		}{"ok"})
	case "/readyz":
		if r.Method != http.MethodGet {
			writeFailure(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		ready := !h.draining.Load()
		status := http.StatusOK
		if !ready {
			status = http.StatusServiceUnavailable
		}
		writeJSON(w, status, struct {
			Ready  bool     `json:"ready"`
			Device string   `json:"device"`
			Models []string `json:"models"`
		}{ready, h.device, h.models})
	case "/v1/detect":
		h.detect(w, r)
	default:
		writeFailure(w, http.StatusNotFound, "not_found")
	}
}

func (h *Handler) supports(models []string) bool {
	if inference.ValidateModels(models) != nil {
		return false
	}
	for _, m := range models {
		if !slices.Contains(h.models, m) {
			return false
		}
	}
	return true
}

func (h *Handler) detect(w http.ResponseWriter, r *http.Request) {
	// Authentication precedes admission and all body reads. Hashing both
	// credentials fixes comparison length without disclosing token length.
	authorizations := r.Header.Values("Authorization")
	var provided string
	if len(authorizations) == 1 {
		provided = authorizations[0]
	}
	digest := sha256.Sum256([]byte(provided))
	if subtle.ConstantTimeCompare(digest[:], h.auth[:]) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeFailure(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method == http.MethodHead {
		if h.draining.Load() {
			writeHeadFailure(w, http.StatusServiceUnavailable, "draining")
			return
		}
		models := strings.SplitN(r.Header.Get(modelsHeader), ",", 3)
		if len(r.Header.Values(modelsHeader)) != 1 || !h.supports(models) {
			writeHeadFailure(w, http.StatusBadRequest, "models_unsupported")
			return
		}
		w.Header().Set(generationHeader, h.generation)
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		writeFailure(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if !jsonContentType(r.Header.Get("Content-Type")) || r.Header.Get("Content-Encoding") != "" {
		writeFailure(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	if r.ContentLength > maxRequestBytes {
		writeFailure(w, http.StatusRequestEntityTooLarge, "body_too_large")
		return
	}
	if h.draining.Load() {
		writeFailure(w, http.StatusServiceUnavailable, "draining")
		return
	}
	select {
	case h.admission <- struct{}{}:
		defer func() { <-h.admission }()
	default:
		writeFailure(w, http.StatusServiceUnavailable, "admission_limit")
		return
	}
	if h.draining.Load() {
		writeFailure(w, http.StatusServiceUnavailable, "draining")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	// Bound body reception as well as inference, including when embedded in
	// an http.Server with different global timeout settings.
	controller := http.NewResponseController(w)
	if err := controller.SetReadDeadline(time.Now().Add(requestTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		writeFailure(w, http.StatusServiceUnavailable, "deadline")
		return
	}
	defer func() {
		if err := controller.SetReadDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
			slog.Warn("reset privacy inference read deadline", "error", err)
		}
	}()
	if err := controller.SetWriteDeadline(time.Now().Add(requestTimeout + 5*time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		writeFailure(w, http.StatusServiceUnavailable, "deadline")
		return
	}
	defer func() {
		if err := controller.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
			slog.Warn("reset privacy inference write deadline", "error", err)
		}
	}()
	var req inference.Request
	if decodeJSON(r.Body, maxRequestBytes, &req) != nil || inference.ValidateRequest(req) != nil {
		writeFailure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !h.supports(req.Models) {
		writeFailure(w, http.StatusBadRequest, "models_unsupported")
		return
	}
	if req.Generation == "" && req.Options != (inference.Options{}) {
		writeFailure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if req.Generation != "" && req.Generation != h.generation {
		writeFailure(w, http.StatusServiceUnavailable, "generation_mismatch")
		return
	}
	w.Header().Set(generationHeader, h.generation)
	results, err := h.scanner.Scan(ctx, req)
	if err != nil || ctx.Err() != nil || inference.ValidateResults(req, results) != nil {
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			writeFailure(w, http.StatusServiceUnavailable, "scan_timeout")
		case ctx.Err() != nil:
			writeFailure(w, http.StatusServiceUnavailable, "scan_canceled")
		case err != nil:
			writeScanFailure(w, err)
		default:
			writeFailure(w, http.StatusServiceUnavailable, "invalid_results")
		}
		return
	}
	writeJSON(w, http.StatusOK, response{Results: results})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	payload, err := json.Marshal(value)
	if err != nil || len(payload) > maxResponseBytes {
		writeFailure(w, http.StatusServiceUnavailable, "encode_failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func logFailure(status int, reason string, detail ...string) {
	attrs := []any{"status", status, "reason", reason}
	if len(detail) > 0 && detail[0] != "" {
		attrs = append(attrs, "detail", detail[0])
	}
	slog.Warn("privacy_inference_failed", attrs...)
}

// writeFailure logs the failure and answers with a fixed body. The response
// carries the failure reason in X-Privacy-Failure; a caller that knows more
// sets a richer value first.
func writeFailure(w http.ResponseWriter, status int, reason string, detail ...string) {
	logFailure(status, reason, detail...)
	if w.Header().Get(failureHeader) == "" {
		w.Header().Set(failureHeader, reason)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte("{\"error\":\"inference unavailable\"}\n"))
}

// writeScanFailure answers a failed scan. Its header names the failing model
// and content-free failure class, never native diagnostics or input text.
func writeScanFailure(w http.ResponseWriter, err error) {
	value := "scan_failed:" + inference.Reason(err)
	if model := inference.ModelOf(err); model != "" {
		value = "scan_failed:" + model + ":" + inference.Reason(err)
	}
	w.Header().Set(failureHeader, value)
	writeFailure(w, http.StatusServiceUnavailable, "scan_failed", failureDetail(err))
}

// writeHeadFailure answers a failed HEAD check without a body.
func writeHeadFailure(w http.ResponseWriter, status int, reason string) {
	logFailure(status, reason)
	w.Header().Set(failureHeader, reason)
	w.WriteHeader(status)
}

// failureDetail keeps local error text short and single-line so log records
// stay bounded and cannot be split by embedded control characters.
func failureDetail(err error) string {
	if err == nil {
		return ""
	}
	var b strings.Builder
	for _, r := range err.Error() {
		if unicode.IsControl(r) {
			r = ' '
		}
		width := utf8.RuneLen(r)
		if width < 0 {
			width = utf8.RuneLen(utf8.RuneError)
		}
		if b.Len()+width > maxFailureDetail {
			break
		}
		_, _ = b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
