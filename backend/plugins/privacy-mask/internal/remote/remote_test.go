package remote

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

const testToken = "test-credential-0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ"

var testRequest = inference.Request{Models: []string{inference.Guard, inference.Filter}, Texts: []string{"Jane Doe", "jane@example.org"}}

type scannerFunc func(context.Context, inference.Request) ([]inference.Result, error)

func (f scannerFunc) Scan(ctx context.Context, req inference.Request) ([]inference.Result, error) {
	return f(ctx, req)
}

func fixtureResults(req inference.Request) []inference.Result {
	results := make([]inference.Result, len(req.Models))
	for i, model := range req.Models {
		results[i] = inference.Result{Model: model, Spans: make([][]inference.Span, len(req.Texts))}
		for j := range req.Texts {
			results[i].Spans[j] = []inference.Span{}
		}
	}
	results[0].Spans[0] = []inference.Span{{Start: 0, End: len(req.Texts[0]), Label: "private_person", Score: .875}}
	return results
}

func fixtureHandler(t *testing.T, scanner inference.Scanner) *Handler {
	t.Helper()
	handler, err := NewHandler(scanner, testToken, "cpu", []string{inference.Guard, inference.Filter})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func trustedClient(t *testing.T, server *httptest.Server, prefix string) *Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := New(server.URL+prefix, testToken, roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func authenticatedRequest(method, path, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestTLSReverseProxyReplicas(t *testing.T) {
	var calls [2]atomic.Int32
	backends := make([]*httptest.Server, 2)
	for i := range backends {
		backends[i] = httptest.NewServer(fixtureHandler(t, scannerFunc(func(_ context.Context, req inference.Request) ([]inference.Result, error) {
			calls[i].Add(1)
			if !reflect.DeepEqual(req, testRequest) {
				t.Error("request changed across transport")
			}
			return fixtureResults(req), nil
		})))
		defer backends[i].Close()
	}
	var next atomic.Uint32
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	proxy := &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			target, _ := url.Parse(backends[(next.Add(1)-1)%2].URL)
			request.SetURL(target)
			request.Out.URL.Path = strings.TrimPrefix(request.In.URL.Path, "/private/detectors")
		},
		Transport: transport,
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	server := httptest.NewTLSServer(proxy)
	defer server.Close()
	client := trustedClient(t, server, "/private/detectors/")
	for range 4 {
		results, err := client.Scan(context.Background(), testRequest)
		if err != nil || !reflect.DeepEqual(results, fixtureResults(testRequest)) {
			t.Fatalf("replica result mismatch, error %v", err)
		}
	}
	if calls[0].Load() != 2 || calls[1].Load() != 2 {
		t.Fatalf("replica routing counts %d %d", calls[0].Load(), calls[1].Load())
	}
	client.Close()
	if _, err := client.Scan(context.Background(), testRequest); err == nil {
		t.Fatal("closed client admitted a request")
	}
}

func TestConcurrentSessionsReachReplicas(t *testing.T) {
	entered := make(chan struct{}, 16)
	release := make(chan struct{})
	backends := make([]*httptest.Server, 4)
	for i := range backends {
		backends[i] = httptest.NewServer(fixtureHandler(t, scannerFunc(func(_ context.Context, req inference.Request) ([]inference.Result, error) {
			entered <- struct{}{}
			<-release
			return fixtureResults(req), nil
		})))
		defer backends[i].Close()
	}
	var next atomic.Uint32
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	proxy := &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			target, _ := url.Parse(backends[(next.Add(1)-1)%4].URL)
			request.SetURL(target)
		},
		Transport: transport,
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	server := httptest.NewTLSServer(proxy)
	defer server.Close()
	client := trustedClient(t, server, "")
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	finished := make(chan error, 16)
	for range 16 {
		go func() {
			_, err := client.Scan(context.Background(), testRequest)
			finished <- err
		}()
	}
	for range 16 {
		select {
		case <-entered:
		case err := <-finished:
			t.Fatalf("session failed before replicas reached capacity, error %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("sixteen sessions did not reach replicas concurrently")
		}
	}
	close(release)
	for range 16 {
		if err := <-finished; err != nil {
			t.Fatal(err)
		}
	}
}

func TestClientSettingsAndVerifiedTrust(t *testing.T) {
	for _, endpoint := range []string{"http://localhost", "https://", "https://user:password@example.org", "https://example.org?key=value", "https://example.org#fragment", "https://example.org?"} {
		if _, err := New(endpoint, testToken, nil); err == nil {
			t.Errorf("accepted invalid endpoint %q", endpoint)
		}
	}
	for _, token := range []string{"", strings.Repeat("a", 31), strings.Repeat("a", 4097), testToken + " ", testToken + "\n", testToken + "\x7f", testToken + "é"} {
		if _, err := New("https://example.org", token, nil); err == nil {
			t.Error("accepted invalid credential")
		}
	}
	server := httptest.NewUnstartedServer(fixtureHandler(t, scannerFunc(func(_ context.Context, req inference.Request) ([]inference.Result, error) {
		return fixtureResults(req), nil
	})))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	for _, roots := range []*x509.CertPool{nil, x509.NewCertPool()} {
		client, err := New(server.URL, testToken, roots)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Scan(context.Background(), testRequest)
		client.Close()
		if err == nil || !errors.Is(err, errUnavailable) || strings.Contains(err.Error(), testToken) {
			t.Fatal("untrusted certificate accepted or credential leaked")
		}
	}
	client := trustedClient(t, server, "")
	if _, err := client.Scan(context.Background(), testRequest); err != nil {
		t.Fatal(err)
	}
}

func TestClientIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:1")
	t.Setenv("HTTP_PROXY", "http://proxy.invalid:1")
	t.Setenv("ALL_PROXY", "http://proxy.invalid:1")
	t.Setenv("NO_PROXY", "")
	server := httptest.NewTLSServer(fixtureHandler(t, scannerFunc(func(_ context.Context, req inference.Request) ([]inference.Result, error) {
		return fixtureResults(req), nil
	})))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	// The test certificate includes a DNS name. Use it to exercise a remote
	// hostname while resolving only this test's connection to loopback.
	client, err := New("https://"+server.Certificate().DNSNames[0], testToken, roots)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != server.Certificate().DNSNames[0]+":443" {
			return nil, errors.New("unexpected proxy connection")
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	if _, err := client.Scan(context.Background(), testRequest); err != nil {
		t.Fatal("environment proxy affected verified HTTPS request")
	}
}

func TestEscapedProxyPrefix(t *testing.T) {
	var path string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.EscapedPath()
		writeJSON(w, http.StatusOK, response{Results: fixtureResults(testRequest)})
	}))
	defer server.Close()
	client := trustedClient(t, server, "/private%2Fdetectors/")
	if _, err := client.Scan(context.Background(), testRequest); err != nil {
		t.Fatal(err)
	}
	if path != "/private%2Fdetectors/v1/detect" {
		t.Fatalf("escaped reverse-proxy prefix changed to %q", path)
	}
}

func TestRedirectRefusedWithoutCredentialForwarding(t *testing.T) {
	var forwarded atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	client := trustedClient(t, server, "")
	if _, err := client.Scan(context.Background(), testRequest); err == nil || forwarded.Load() != 0 {
		t.Fatal("redirect followed")
	}
}

func TestCancellationReachesScanner(t *testing.T) {
	entered := make(chan struct{})
	canceled := make(chan struct{})
	server := httptest.NewTLSServer(fixtureHandler(t, scannerFunc(func(ctx context.Context, _ inference.Request) ([]inference.Result, error) {
		close(entered)
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	})))
	defer server.Close()
	client := trustedClient(t, server, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := client.Scan(ctx, testRequest)
		finished <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("scanner did not receive request")
	}
	cancel()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation lost, error %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client did not cancel")
	}
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("scanner context was not canceled")
	}
}

type forbiddenBody struct{ reads atomic.Int32 }

func (b *forbiddenBody) Read([]byte) (int, error) {
	b.reads.Add(1)
	return 0, errors.New("sensitive request body must not be read")
}
func (*forbiddenBody) Close() error { return nil }

func TestAuthenticationAdmissionAndDrain(t *testing.T) {
	entered := make(chan struct{}, maxConcurrent)
	release := make(chan struct{})
	handler := fixtureHandler(t, scannerFunc(func(_ context.Context, req inference.Request) ([]inference.Result, error) {
		entered <- struct{}{}
		<-release
		return fixtureResults(req), nil
	}))
	payload, _ := json.Marshal(testRequest)
	finished := make(chan struct{}, maxConcurrent)
	for range maxConcurrent {
		go func() {
			handler.ServeHTTP(httptest.NewRecorder(), authenticatedRequest(http.MethodPost, "/v1/detect", string(payload)))
			finished <- struct{}{}
		}()
	}
	for range maxConcurrent {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("concurrency fixture did not enter scanner")
		}
	}
	for _, authorized := range []bool{false, true} {
		body := new(forbiddenBody)
		req := authenticatedRequest(http.MethodPost, "/v1/detect", "")
		req.Body = body
		want := http.StatusServiceUnavailable
		if !authorized {
			req.Header.Del("Authorization")
			want = http.StatusUnauthorized
		}
		reply := httptest.NewRecorder()
		handler.ServeHTTP(reply, req)
		if reply.Code != want || body.reads.Load() != 0 {
			close(release)
			t.Fatal("authentication or saturated admission read a body")
		}
	}
	handler.Drain()
	ready := httptest.NewRecorder()
	handler.ServeHTTP(ready, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if ready.Code != http.StatusServiceUnavailable || !strings.Contains(ready.Body.String(), `"ready":false`) {
		close(release)
		t.Fatal("draining service retained readiness")
	}
	close(release)
	for range maxConcurrent {
		<-finished
	}
	reply := httptest.NewRecorder()
	handler.ServeHTTP(reply, authenticatedRequest(http.MethodPost, "/v1/detect", string(payload)))
	if reply.Code != http.StatusServiceUnavailable {
		t.Fatal("draining service admitted a new request")
	}
}

func TestRequestRejectionsAndPrivacy(t *testing.T) {
	var scanned atomic.Int32
	handler := fixtureHandler(t, scannerFunc(func(_ context.Context, req inference.Request) ([]inference.Result, error) {
		scanned.Add(1)
		return nil, errors.New("sensitive-native-error jane@example.org")
	}))
	valid, _ := json.Marshal(testRequest)
	cases := []struct {
		name   string
		body   string
		mutate func(*http.Request)
		status int
	}{
		{"empty", "", nil, 400},
		{"null", "null", nil, 400},
		{"missing-texts", `{"models":["astrlink-guard"]}`, nil, 400},
		{"empty-text", `{"models":["astrlink-guard"],"texts":[""]}`, nil, 400},
		{"unknown-field", `{"models":["astrlink-guard"],"texts":["jane@example.org"],"token":"secret"}`, nil, 400},
		{"trailing", string(valid) + "{}", nil, 400},
		{"invalid-utf8", "{\"models\":[\"astrlink-guard\"],\"texts\":[\"\xff\"]}", nil, 400},
		{"unknown-model", `{"models":["other"],"texts":["jane@example.org"]}`, nil, 400},
		{"unversioned-batching", `{"models":["astrlink-guard"],"texts":["test"],"batching":true}`, nil, 400},
		{"raw-partition", `{"models":["astrlink-guard"],"texts":["test"],"partition":"jane@example.org"}`, nil, 400},
		{"invalid-generation", `{"models":["astrlink-guard"],"texts":["test"],"generation":"not a digest"}`, nil, 400},
		{"wrong-method", string(valid), func(r *http.Request) { r.Method = http.MethodGet }, 405},
		{"wrong-type", string(valid), func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415},
		{"compressed", string(valid), func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, 415},
		{"oversized-declared", string(valid), func(r *http.Request) { r.ContentLength = maxRequestBytes + 1 }, 413},
		{"missing-auth", string(valid), func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"wrong-auth", string(valid), func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+testToken+"x") }, 401},
		{"duplicate-auth", string(valid), func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+testToken) }, 401},
		{"native-error", string(valid), nil, 503},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := authenticatedRequest(http.MethodPost, "/v1/detect", tc.body)
			if tc.mutate != nil {
				tc.mutate(req)
			}
			reply := httptest.NewRecorder()
			handler.ServeHTTP(reply, req)
			if reply.Code != tc.status {
				t.Fatalf("status %d, want %d", reply.Code, tc.status)
			}
			for _, secret := range []string{"jane@example.org", "sensitive-native-error", testToken} {
				if strings.Contains(reply.Body.String(), secret) {
					t.Fatal("response leaked sensitive content")
				}
			}
		})
	}
	if scanned.Load() != 1 {
		t.Fatalf("invalid requests reached scanner %d times", scanned.Load())
	}
}

func TestEscapedRequestAndWireLimits(t *testing.T) {
	handler := fixtureHandler(t, scannerFunc(func(_ context.Context, req inference.Request) ([]inference.Result, error) {
		return fixtureResults(req), nil
	}))
	req := inference.Request{Models: []string{inference.Guard}, Texts: []string{strings.Repeat("\x01", inference.MaxBytes)}}
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) <= inference.MaxBytes {
		t.Fatal("fixture must exercise JSON escape expansion")
	}
	reply := httptest.NewRecorder()
	handler.ServeHTTP(reply, authenticatedRequest(http.MethodPost, "/v1/detect", string(payload)))
	if reply.Code != http.StatusOK {
		t.Fatalf("legal escaped request rejected with %d", reply.Code)
	}
	for _, body := range []io.Reader{
		io.MultiReader(bytes.NewReader(payload), strings.NewReader(strings.Repeat(" ", maxRequestBytes-len(payload)+1))),
		strings.NewReader(`{"models":["astrlink-guard"],"texts":["` + strings.Repeat("x", inference.MaxBytes+1) + `"]}`),
	} {
		request := authenticatedRequest(http.MethodPost, "/v1/detect", "")
		request.Body = io.NopCloser(body)
		request.ContentLength = -1
		reply := httptest.NewRecorder()
		handler.ServeHTTP(reply, request)
		if reply.Code != http.StatusBadRequest {
			t.Fatalf("oversized streamed request accepted with %d", reply.Code)
		}
	}
}

func TestMalformedResponsesFailClosed(t *testing.T) {
	cases := []string{
		`{}`,
		`{"results":null}`,
		`{"results":[]}`,
		`{"results":[{"model":"astrlink-guard","spans":[null]}]}`,
		`{"results":[{"model":"astrlink-guard","spans":[[]]}],"text":"jane@example.org"}`,
		`{"results":[{"model":"privacy-filter","spans":[[]]}]}`,
		`{"results":[{"model":"astrlink-guard","spans":[[{"end":1,"label":"private_person","score":0.5}]]}]}`,
		`{"results":[{"model":"astrlink-guard","spans":[[{"start":0,"end":1,"label":"private_person"}]]}]}`,
		`{"results":[{"model":"astrlink-guard","spans":[[{"start":0,"end":1,"label":"private_person","score":2}]]}]}`,
		`{"results":[{"model":"astrlink-guard","spans":[[{"start":0,"end":1,"label":"private_person","score":0.5}]]}]}{}`,
		`{"results":[{"model":"astrlink-guard","spans":[[{"start":0,"end":1,"label":"unknown","score":0.5}]]}]}`,
		strings.Repeat(" ", maxResponseBytes+1),
	}
	var index atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, cases[index.Load()])
	}))
	defer server.Close()
	client := trustedClient(t, server, "")
	req := inference.Request{Models: []string{inference.Guard}, Texts: []string{"é"}}
	for i := range cases {
		index.Store(int32(i))
		if _, err := client.Scan(context.Background(), req); err == nil || strings.Contains(err.Error(), "jane@example.org") {
			t.Errorf("malformed response %d accepted or leaked content", i)
		}
	}
}

func TestClientErrorsWrapUnavailableWithDetail(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client := trustedClient(t, server, "")
	if _, err := client.Scan(context.Background(), testRequest); !errors.Is(err, errUnavailable) || !strings.Contains(err.Error(), "status 503") || strings.Contains(err.Error(), testToken) {
		t.Fatalf("scan error did not carry status detail: %v", err)
	}
	if _, err := client.Generation(context.Background(), testRequest.Models); !errors.Is(err, errUnavailable) || !strings.Contains(err.Error(), "status 503") || strings.Contains(err.Error(), testToken) {
		t.Fatalf("generation error did not carry status detail: %v", err)
	}
	malformed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"results":`)
	}))
	defer malformed.Close()
	broken := trustedClient(t, malformed, "")
	if _, err := broken.Scan(context.Background(), testRequest); !errors.Is(err, errUnavailable) || !strings.Contains(err.Error(), "decode response") || strings.Contains(err.Error(), testToken) {
		t.Fatalf("decode error did not carry detail: %v", err)
	}
}

func TestClientReportsWorkerFailureContext(t *testing.T) {
	handler := fixtureHandler(t, scannerFunc(func(context.Context, inference.Request) ([]inference.Result, error) {
		return nil, &inference.ModelError{Model: inference.Guard, Err: inference.Fail(inference.ClassTokenLimit, errors.New("native jane@example.org"))}
	}))
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	client := trustedClient(t, server, "")
	if _, err := client.Scan(context.Background(), testRequest); !errors.Is(err, errUnavailable) || !strings.Contains(err.Error(), "status 503: scan_failed:astrlink-guard:token_limit") || strings.Contains(err.Error(), "jane@example.org") {
		t.Fatalf("scan error did not carry the failure context: %v", err)
	}
	// A malformed header from a peer is ignored instead of reaching the log.
	broken := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(failureHeader, "scan_failed bad value")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer broken.Close()
	other := trustedClient(t, broken, "")
	if _, err := other.Scan(context.Background(), testRequest); !errors.Is(err, errUnavailable) || err.Error() != "privacy inference unavailable: status 503" {
		t.Fatalf("malformed failure header was not ignored: %v", err)
	}
}

func TestWorkerLogsInferenceFailure(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	handler := fixtureHandler(t, scannerFunc(func(context.Context, inference.Request) ([]inference.Result, error) {
		return nil, errors.New("native engine failed\nwith newline")
	}))
	payload, _ := json.Marshal(testRequest)
	reply := httptest.NewRecorder()
	handler.ServeHTTP(reply, authenticatedRequest(http.MethodPost, "/v1/detect", string(payload)))
	if reply.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", reply.Code)
	}
	found := false
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var event map[string]any
		if json.Unmarshal([]byte(line), &event) != nil || event["msg"] != "privacy_inference_failed" {
			continue
		}
		found = true
		if event["reason"] != "scan_failed" || event["status"] != float64(http.StatusServiceUnavailable) || event["detail"] != "native engine failed with newline" {
			t.Fatalf("unexpected failure event %v", event)
		}
	}
	if !found {
		t.Fatal("missing privacy_inference_failed event")
	}
	for _, secret := range []string{"jane@example.org", "Jane Doe", testToken} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("failure log leaked request content or credential")
		}
	}
}

func TestHealthMetadataAndInvalidScannerResults(t *testing.T) {
	handler := fixtureHandler(t, scannerFunc(func(_ context.Context, req inference.Request) ([]inference.Result, error) {
		results := fixtureResults(req)
		results[0].Spans[1] = nil
		return results, nil
	}))
	for _, path := range []string{"/healthz", "/readyz"} {
		reply := httptest.NewRecorder()
		handler.ServeHTTP(reply, httptest.NewRequest(http.MethodGet, path, nil))
		if reply.Code != http.StatusOK || strings.Contains(reply.Body.String(), testToken) || strings.Contains(reply.Body.String(), "jane@example.org") {
			t.Fatal("health metadata unavailable or sensitive")
		}
	}
	payload, _ := json.Marshal(testRequest)
	reply := httptest.NewRecorder()
	handler.ServeHTTP(reply, authenticatedRequest(http.MethodPost, "/v1/detect", string(payload)))
	if reply.Code != http.StatusServiceUnavailable {
		t.Fatal("invalid native response escaped validation")
	}
}
