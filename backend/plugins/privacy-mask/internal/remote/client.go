// Package remote implements the stateless privacy detector transport.
package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

const (
	maxRequestBytes     = 6*inference.MaxBytes + 16<<10
	maxResponseBytes    = 4 << 20
	maxConcurrent       = 4
	maxClientConcurrent = 16
	requestTimeout      = 2 * time.Minute
)

var (
	errSettings    = errors.New("invalid privacy inference settings")
	errUnavailable = errors.New("privacy inference unavailable")
)

// unavailable wraps errUnavailable with a content-free detail. Callers keep
// matching it with errors.Is while operators can see which stage failed.
func unavailable(detail string) error {
	return fmt.Errorf("%w: %s", errUnavailable, detail)
}

type response struct {
	Results []inference.Result `json:"results"`
}

// Client sends text only to its configured, certificate-verified HTTPS service.
// Close releases idle connections and prevents new scans.
type Client struct {
	endpoint      string
	authorization string
	http          *http.Client
	transport     *http.Transport
	admission     chan struct{}
	closed        atomic.Bool
}

var _ inference.Scanner = (*Client)(nil)

// New accepts a base URL, including an optional reverse-proxy path prefix.
// A nil roots pool uses system trust. A supplied pool exclusively trusts the
// operator's deployment CAs. Proxy environment variables and redirects are
// never used.
func New(endpoint, token string, roots *x509.CertPool) (*Client, error) {
	base, err := url.Parse(endpoint)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.Hostname() == "" || base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" || base.Opaque != "" || !validToken(token) {
		return nil, errSettings
	}
	base.RawPath = strings.TrimRight(base.EscapedPath(), "/") + "/v1/detect"
	base.Path, _ = url.PathUnescape(base.RawPath)
	if roots != nil {
		roots = roots.Clone()
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  requestTimeout + 5*time.Second,
		IdleConnTimeout:        90 * time.Second,
		MaxConnsPerHost:        maxClientConcurrent,
		MaxIdleConns:           maxClientConcurrent,
		MaxIdleConnsPerHost:    maxClientConcurrent,
		MaxResponseHeaderBytes: 16 << 10,
		DisableCompression:     true,
	}
	return &Client{
		endpoint:      base.String(),
		authorization: "Bearer " + token,
		transport:     transport,
		http: &http.Client{
			Transport:     transport,
			Timeout:       requestTimeout + 5*time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		admission: make(chan struct{}, maxClientConcurrent),
	}, nil
}

const (
	generationHeader = "X-Privacy-Generation"
	modelsHeader     = "X-Privacy-Models"
	// failureHeader names a failed request's content-free reason, failing
	// model and engine failure class, so the plugin log can record why
	// inference failed without reading the worker log.
	failureHeader = "X-Privacy-Failure"
)

const maxFailureContext = 256

// failureContext returns the worker's content-free failure description from a
// failed response. Missing, oversized or malformed values are ignored.
func failureContext(reply *http.Response) string {
	values := reply.Header.Values(failureHeader)
	if len(values) != 1 || values[0] == "" || len(values[0]) > maxFailureContext {
		return ""
	}
	for i := range len(values[0]) {
		if c := values[0][i]; c <= ' ' || c > '~' {
			return ""
		}
	}
	return values[0]
}

func statusDetail(reply *http.Response) string {
	detail := fmt.Sprintf("status %d", reply.StatusCode)
	if failure := failureContext(reply); failure != "" {
		detail += ": " + failure
	}
	return detail
}

// Generation checks the selected models with the authenticated service even
// on an all-cache-hit request. A deployment change must invalidate prior hits
// before sending any text. A different replica can serve the subsequent POST.
func (c *Client) Generation(ctx context.Context, models []string) (string, error) {
	if c.closed.Load() {
		return "", unavailable("client closed")
	}
	if inference.ValidateModels(models) != nil {
		return "", unavailable("invalid models")
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodHead, c.endpoint, nil)
	if err != nil {
		return "", unavailable("request build failed: " + err.Error())
	}
	r.Header.Set("Authorization", c.authorization)
	r.Header.Set(modelsHeader, strings.Join(models, ","))
	r.Header.Set("Cache-Control", "no-store")
	reply, err := c.http.Do(r)
	if err != nil {
		return "", contextError(ctx, unavailable("transport error: "+err.Error()))
	}
	g := reply.Header.Values(generationHeader)
	if err := reply.Body.Close(); err != nil {
		return "", unavailable("close response: " + err.Error())
	}
	if reply.StatusCode != http.StatusOK {
		return "", unavailable(statusDetail(reply))
	}
	if len(g) != 1 {
		return "", unavailable("missing generation header")
	}
	if !inference.ValidDigest(g[0]) {
		return "", unavailable("invalid generation header")
	}
	return g[0], nil
}

func (c *Client) Scan(ctx context.Context, req inference.Request) (_ []inference.Result, err error) {
	if err := inference.ValidateRequest(req); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.closed.Load() {
		return nil, unavailable("client closed")
	}
	select {
	case c.admission <- struct{}{}:
		defer func() { <-c.admission }()
	default:
		return nil, unavailable("admission limit reached")
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, unavailable("encode request: " + err.Error())
	}
	if len(payload) > maxRequestBytes {
		return nil, unavailable("request too large")
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, unavailable("request build failed: " + err.Error())
	}
	httpReq.Header.Set("Authorization", c.authorization)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	reply, err := c.http.Do(httpReq)
	if err != nil {
		return nil, contextError(ctx, unavailable("transport error: "+err.Error()))
	}
	defer func() {
		if closeErr := reply.Body.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	if reply.StatusCode != http.StatusOK {
		return nil, unavailable(statusDetail(reply))
	}
	if !jsonContentType(reply.Header.Get("Content-Type")) {
		return nil, unavailable("unexpected content type")
	}
	if reply.ContentLength > maxResponseBytes {
		return nil, unavailable("response too large")
	}
	if reply.Header.Get("Content-Encoding") != "" {
		return nil, unavailable("unexpected content encoding")
	}
	if req.Generation != "" {
		g := reply.Header.Values(generationHeader)
		if len(g) != 1 {
			return nil, unavailable("missing generation header")
		}
		if g[0] != req.Generation {
			return nil, unavailable("generation mismatch")
		}
	}
	var decoded response
	if err := decodeJSON(reply.Body, maxResponseBytes, &decoded); err != nil {
		return nil, contextError(ctx, err)
	}
	if err := inference.ValidateResults(req, decoded.Results); err != nil {
		return nil, contextError(ctx, unavailable("invalid results: "+err.Error()))
	}
	return decoded.Results, nil
}

func (c *Client) Close() {
	c.closed.Store(true)
	c.transport.CloseIdleConnections()
}

func validToken(token string) bool {
	if len(token) < 32 || len(token) > 4096 {
		return false
	}
	for i := range len(token) {
		if token[i] < '!' || token[i] > '~' {
			return false
		}
	}
	return true
}

func authorizationHash(token string) [sha256.Size]byte {
	return sha256.Sum256([]byte("Bearer " + token))
}

// contextError prefers the caller's context error so timeouts and
// cancellations remain distinguishable, otherwise it returns the cause.
func contextError(ctx context.Context, cause error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return cause
}

func decodeJSON(body io.Reader, limit int64, target any) error {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return unavailable("read response: " + err.Error())
	}
	if int64(len(data)) > limit {
		return unavailable("response too large")
	}
	if !utf8.Valid(data) {
		return unavailable("response is not valid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return unavailable("decode response: " + err.Error())
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return unavailable("trailing response data")
	}
	return nil
}

func jsonContentType(value string) bool {
	media, _, _ := strings.Cut(value, ";")
	return strings.EqualFold(strings.TrimSpace(media), "application/json")
}
