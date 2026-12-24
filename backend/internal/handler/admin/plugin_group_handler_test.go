package admin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/service"
	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type pluginGroupHTTPRepository struct {
	service.PluginRepository
	groups      []service.ContentPluginGroup
	lookupErr   error
	listErr     error
	setErr      error
	lookupCalls int
}

func (r *pluginGroupHTTPRepository) GetByID(_ context.Context, id int64) (*service.PluginInstallation, error) {
	r.lookupCalls++
	if r.lookupErr != nil {
		return nil, r.lookupErr
	}
	installation := &service.PluginInstallation{ID: id, State: service.PluginStateDisabled}
	capability := service.PluginCapability{ID: service.PluginCapabilityContentProcessor, Platform: "*", AccountType: "*"}
	requirements := service.PluginRequirements{
		PluginProtocol: pluginv1.ProtocolVersion,
		UIBridge:       pluginv1.UIBridgeVersion,
		ContentAPI:     pluginv1.ContentAPIVersion,
	}
	if id == 8 {
		capability = service.PluginCapability{ID: service.PluginCapabilityOpenAIOAuthOutbound, Platform: service.PlatformOpenAI, AccountType: service.AccountTypeOAuth}
		requirements.ContentAPI = 0
		requirements.TransportAPI = pluginv1.TransportAPIVersion
	}
	installation.Manifest = service.PluginManifest{Capabilities: []service.PluginCapability{capability}, Requires: requirements}
	installation.Bindings = []service.PluginBinding{{
		PluginID: id, Capability: capability.ID, Platform: capability.Platform, AccountType: capability.AccountType,
	}}
	return installation, nil
}

func (r *pluginGroupHTTPRepository) ListContentPluginGroups(_ context.Context, pluginID int64) ([]service.ContentPluginGroup, error) {
	if pluginID != 7 {
		return nil, fmt.Errorf("unexpected group listing for plugin %d", pluginID)
	}
	return r.groups, r.listErr
}

func (r *pluginGroupHTTPRepository) SetContentPluginGroupEnabled(_ context.Context, pluginID, groupID int64, enabled bool) error {
	if pluginID != 7 {
		return fmt.Errorf("unexpected group update for plugin %d", pluginID)
	}
	if r.setErr != nil {
		return r.setErr
	}
	for i := range r.groups {
		if r.groups[i].ID == groupID {
			r.groups[i].Enabled = enabled
			return nil
		}
	}
	return service.ErrPluginStateChanged
}

func newPluginGroupHTTPRouter(repo *pluginGroupHTTPRepository) *gin.Engine {
	gin.SetMode(gin.TestMode)
	manager := service.NewPluginManager(repo, nil, nil, service.PluginHostInfo{}, nil)
	h := NewPluginHandler(manager)
	router := gin.New()
	router.GET("/plugins/:id/groups", h.ListGroups)
	router.PUT("/plugins/:id/groups/:group_id", h.SetGroupEnabled)
	return router
}

func pluginGroupHTTPRequest(router *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(recorder, request)
	return recorder
}

func TestPluginGroupHTTPListEmpty(t *testing.T) {
	router := newPluginGroupHTTPRouter(&pluginGroupHTTPRepository{})
	recorder := pluginGroupHTTPRequest(router, http.MethodGet, "/plugins/7/groups", "")
	require.Equal(t, http.StatusOK, recorder.Code)
	require.JSONEq(t, `{"code":0,"message":"success","data":[]}`, recorder.Body.String())
}

func TestPluginGroupHTTPSetOneGroupWhilePluginDisabled(t *testing.T) {
	repo := &pluginGroupHTTPRepository{groups: []service.ContentPluginGroup{
		{ID: 9, Name: "OpenAI", Platform: service.PlatformOpenAI, Status: service.StatusActive, Enabled: true},
		{ID: 10, Name: "Anthropic", Platform: service.PlatformAnthropic, Status: service.StatusDisabled, Enabled: true},
	}}
	router := newPluginGroupHTTPRouter(repo)
	for _, enabled := range []bool{false, true} {
		recorder := pluginGroupHTTPRequest(router, http.MethodPut, "/plugins/7/groups/9", fmt.Sprintf(`{"enabled":%t}`, enabled))
		require.Equal(t, http.StatusOK, recorder.Code)
		require.JSONEq(t, fmt.Sprintf(`{"code":0,"message":"success","data":{"group_id":9,"enabled":%t}}`, enabled), recorder.Body.String())

		recorder = pluginGroupHTTPRequest(router, http.MethodGet, "/plugins/7/groups", "")
		require.Equal(t, http.StatusOK, recorder.Code)
		require.JSONEq(t, fmt.Sprintf(`{"code":0,"message":"success","data":[
			{"id":9,"name":"OpenAI","platform":"openai","status":"active","enabled":%t},
			{"id":10,"name":"Anthropic","platform":"anthropic","status":"disabled","enabled":true}
		]}`, enabled), recorder.Body.String())
	}
}

func TestPluginGroupHTTPRejectsInvalidRequests(t *testing.T) {
	repo := &pluginGroupHTTPRepository{}
	router := newPluginGroupHTTPRouter(repo)
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "empty"},
		{name: "missing", body: `{}`},
		{name: "null field", body: `{"enabled":null}`},
		{name: "null body", body: `null`},
		{name: "string", body: `{"enabled":"false"}`},
		{name: "number", body: `{"enabled":0}`},
		{name: "array", body: `[{"enabled":false}]`},
		{name: "unknown field", body: `{"enabled":false,"sensitive-canary":1}`},
		{name: "case variant", body: `{"Enabled":false}`},
		{name: "duplicates", body: `{"enabled":false,"enabled":true}`},
		{name: "escaped duplicate", body: `{"enabled":false,"enabl\u0065d":false}`},
		{name: "malformed", body: `{"enabled" false}`},
		{name: "missing closing brace", body: `{"enabled":false`},
		{name: "trailing comma", body: `{"enabled":false,}`},
		{name: "trailing object", body: `{"enabled":false}{}`},
		{name: "trailing scalar", body: `{"enabled":false} null`},
		{name: "trailing garbage", body: `{"enabled":false}sensitive-canary`},
		{name: "oversized with valid prefix", body: `{"enabled":false}` + strings.Repeat(" ", pluginGroupBodyMaxBytes)},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := pluginGroupHTTPRequest(router, http.MethodPut, "/plugins/7/groups/9", test.body)
			require.Equal(t, http.StatusBadRequest, recorder.Code)
			require.Contains(t, recorder.Body.String(), "插件分组设置参数无效")
			require.NotContains(t, recorder.Body.String(), "sensitive-canary")
		})
	}
	for _, id := range []string{"0", "-1", "invalid", "9223372036854775808"} {
		for _, route := range []struct{ method, path, message string }{
			{http.MethodGet, "/plugins/" + id + "/groups", "插件 ID 无效"},
			{http.MethodPut, "/plugins/" + id + "/groups/9", "插件 ID 无效"},
			{http.MethodPut, "/plugins/7/groups/" + id, "分组 ID 无效"},
		} {
			recorder := pluginGroupHTTPRequest(router, route.method, route.path, `{"enabled":false}`)
			require.Equal(t, http.StatusBadRequest, recorder.Code, route.path)
			require.Contains(t, recorder.Body.String(), route.message)
		}
	}
	require.Zero(t, repo.lookupCalls)
}

func TestPluginGroupHTTPReturnsStaticErrors(t *testing.T) {
	const canary = "sensitive-repository-canary"
	backendError := errors.New(canary)
	for _, test := range []struct {
		name    string
		method  string
		path    string
		repo    *pluginGroupHTTPRepository
		status  int
		message string
	}{
		{"transport list", http.MethodGet, "/plugins/8/groups", &pluginGroupHTTPRepository{}, http.StatusBadRequest, "此插件不支持分组设置"},
		{"transport update", http.MethodPut, "/plugins/8/groups/9", &pluginGroupHTTPRepository{}, http.StatusBadRequest, "此插件不支持分组设置"},
		{"missing plugin", http.MethodGet, "/plugins/7/groups", &pluginGroupHTTPRepository{lookupErr: fmt.Errorf("%s: %w", canary, sql.ErrNoRows)}, http.StatusNotFound, "插件不存在"},
		{"typed missing plugin", http.MethodPut, "/plugins/7/groups/9", &pluginGroupHTTPRepository{lookupErr: infraerrors.NotFound("HIDDEN", canary)}, http.StatusNotFound, "插件不存在"},
		{"changed state", http.MethodPut, "/plugins/7/groups/9", &pluginGroupHTTPRepository{setErr: fmt.Errorf("%s: %w", canary, service.ErrPluginStateChanged)}, http.StatusConflict, "插件或分组状态已变化，请刷新后重试"},
		{"lookup error", http.MethodGet, "/plugins/7/groups", &pluginGroupHTTPRepository{lookupErr: backendError}, http.StatusInternalServerError, "插件分组设置暂时不可用"},
		{"list error", http.MethodGet, "/plugins/7/groups", &pluginGroupHTTPRepository{listErr: backendError}, http.StatusInternalServerError, "插件分组设置暂时不可用"},
		{"write error", http.MethodPut, "/plugins/7/groups/9", &pluginGroupHTTPRepository{setErr: backendError}, http.StatusInternalServerError, "插件分组设置暂时不可用"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var body string
			if test.method == http.MethodPut {
				body = `{"enabled":false}`
			}
			recorder := pluginGroupHTTPRequest(newPluginGroupHTTPRouter(test.repo), test.method, test.path, body)
			require.Equal(t, test.status, recorder.Code)
			require.Contains(t, recorder.Body.String(), test.message)
			require.NotContains(t, recorder.Body.String(), canary)
		})
	}
}
