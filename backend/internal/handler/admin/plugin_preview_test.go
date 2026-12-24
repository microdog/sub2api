package admin

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/httputil"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type previewHTTPRepository struct {
	service.PluginRepository
	calls int
}

func (r *previewHTTPRepository) GetByID(context.Context, int64) (*service.PluginInstallation, error) {
	r.calls++
	return nil, errors.New("preview-sensitive-repository-canary")
}

func TestPluginPreviewHTTPBindingAndLimits(t *testing.T) {
	gin.SetMode(gin.TestMode)
	repository := &previewHTTPRepository{}
	manager := service.NewPluginManager(repository, nil, nil, service.PluginHostInfo{}, nil)
	router := gin.New()
	router.POST("/plugins/:id/preview", NewPluginHandler(manager).Preview)
	for _, test := range []struct {
		name string
		id   string
		body string
	}{
		{name: "invalid id", id: "raw-sensitive-canary", body: `{"config":{},"text":"sample"}`},
		{name: "missing config", body: `{"text":"sample"}`},
		{name: "null config", body: `{"config":null,"text":"sample"}`},
		{name: "array config", body: `{"config":[],"text":"sample"}`},
		{name: "missing sample", body: `{"config":{}}`},
		{name: "non-string sample", body: `{"config":{},"text":7}`},
		{name: "trailing object", body: `{"config":{},"text":"sample"} {}`},
		{name: "unknown authorization", body: `{"config":{},"text":"sample","authorization":"raw-sensitive-canary"}`},
		{name: "unknown plugin id", body: `{"config":{},"text":"sample","plugin_id":8}`},
		{name: "invalid external consent", body: `{"config":{},"text":"sample","allow_external":"true"}`},
		{name: "sample overflow", body: `{"config":{},"text":"` + strings.Repeat("x", service.ContentPreviewTextMaxBytes+1) + `"}`},
		{name: "config overflow", body: `{"config":{"padding":"` + strings.Repeat("x", service.ContentPreviewConfigMaxBytes) + `"},"text":"sample"}`},
		{name: "original config overflow", body: `{"config":{"padding":"sensitive-canary"` + strings.Repeat(" ", service.ContentPreviewConfigMaxBytes) + `},"text":"sample"}`},
		{name: "canonical config overflow", body: `{"config":{"padding":"sensitive-canary` + strings.Repeat("<", service.ContentPreviewConfigMaxBytes/2) + `"},"text":"sample"}`},
		{name: "out of range number", body: `{"config":{"sensitive-canary":1e987654321},"text":"sample"}`},
		{name: "body overflow", body: strings.Repeat(" ", service.ContentPreviewBodyMaxBytes+1)},
		{name: "invalid UTF8", body: "{\"config\":{},\"text\":\"\xff\"}"},
	} {
		t.Run(test.name, func(t *testing.T) {
			id := test.id
			if id == "" {
				id = "7"
			}
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, "/plugins/"+id+"/preview", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(recorder, request)
			require.Equal(t, http.StatusBadRequest, recorder.Code)
			require.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
			require.NotContains(t, recorder.Body.String(), "sensitive-canary")
			require.NotContains(t, recorder.Body.String(), "1e987654321")
		})
	}
	require.Zero(t, repository.calls)
}

func TestPluginPreviewHTTPBoundsStalledBodyAndDrain(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := service.NewPluginManager(&previewHTTPRepository{}, nil, nil, service.PluginHostInfo{}, nil)
	router := gin.New()
	router.POST("/plugins/:id/preview", NewPluginHandler(manager).Preview)
	for _, test := range []struct {
		name   string
		parent time.Duration
		idle   time.Duration
	}{
		{name: "absolute deadline", parent: 100 * time.Millisecond, idle: 3 * time.Second},
		{name: "shorter idle deadline", parent: 3 * time.Second, idle: 100 * time.Millisecond},
		{name: "idle timeout disabled", parent: 100 * time.Millisecond},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx, cancel := context.WithTimeout(r.Context(), test.parent)
				defer cancel()
				router.ServeHTTP(w, r.WithContext(ctx))
			})
			// The server's global body cap wraps the idle timeout reader.
			server := httptest.NewServer(httputil.WithBodyReadTimeout(http.MaxBytesHandler(handler, 1<<20), test.idle))
			defer server.Close()
			conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), time.Second)
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
			_, err = io.WriteString(conn, "POST /plugins/7/preview HTTP/1.1\r\nHost: test\r\nContent-Length: 1024\r\n\r\n"+
				`{"config":{},"text":"sensitive-canary`)
			require.NoError(t, err)
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, nil)
			require.NoError(t, err)
			defer func() { _ = response.Body.Close() }()
			body, err := io.ReadAll(response.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusBadRequest, response.StatusCode)
			require.Equal(t, "no-store", response.Header.Get("Cache-Control"))
			require.Contains(t, string(body), "内容预览请求无效或超过大小限制")
			require.NotContains(t, string(body), "sensitive-canary")
			_, err = reader.ReadByte()
			require.ErrorIs(t, err, io.EOF, "net/http must finish draining the timed-out connection")
		})
	}
}

func TestPluginPreviewHTTPReturnsStaticRepositoryErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)
	repository := &previewHTTPRepository{}
	manager := service.NewPluginManager(repository, nil, nil, service.PluginHostInfo{}, nil)
	router := gin.New()
	router.POST("/plugins/:id/preview", NewPluginHandler(manager).Preview)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/plugins/7/preview", strings.NewReader(`{"config":{},"text":"sample","allow_external":true}`))
	router.ServeHTTP(recorder, request)
	require.Equal(t, http.StatusBadRequest, recorder.Code)
	require.Equal(t, 1, repository.calls)
	require.NotContains(t, recorder.Body.String(), "canary")
	require.Contains(t, recorder.Body.String(), "内容预览失败，请检查配置或重试")
	require.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
}
