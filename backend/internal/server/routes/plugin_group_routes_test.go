package routes

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/handler"
	"github.com/Wei-Shaw/sub2api/internal/handler/admin"
	"github.com/Wei-Shaw/sub2api/internal/pkg/adminaccess"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type pluginGroupRouteUsers struct {
	service.UserRepository
	users map[int64]service.User
}

func (r *pluginGroupRouteUsers) GetByID(_ context.Context, id int64) (*service.User, error) {
	user, ok := r.users[id]
	if !ok {
		return nil, service.ErrUserNotFound
	}
	return &user, nil
}

func (*pluginGroupRouteUsers) GetUserAvatar(context.Context, int64) (*service.UserAvatar, error) {
	return nil, nil
}

type pluginGroupRouteCredentials struct {
	service.ScopedAdminKeyRepository
	service.SettingRepository
	keys map[string]*service.ScopedAdminKey
}

func (r *pluginGroupRouteCredentials) InsertScopedAdminKey(_ context.Context, key *service.ScopedAdminKey) error {
	r.keys[key.ID] = key
	return nil
}

func (r *pluginGroupRouteCredentials) GetScopedAdminKey(_ context.Context, id string) (*service.ScopedAdminKey, error) {
	return r.keys[id], nil
}

func (*pluginGroupRouteCredentials) TouchScopedAdminKey(context.Context, string, string, time.Time, string, time.Time) error {
	return nil
}

func (*pluginGroupRouteCredentials) GetValue(_ context.Context, key string) (string, error) {
	if key == service.SettingKeyStepUpEnabled {
		return "true", nil
	}
	return "", service.ErrSettingNotFound
}

type pluginGroupRouteGrants struct {
	service.TotpCache
	adminSession string
}

func (r *pluginGroupRouteGrants) HasStepUpGrant(_ context.Context, userID int64, session string) (bool, error) {
	return userID == 9 && session == r.adminSession, nil
}

type pluginGroupRouteRepository struct{ service.PluginRepository }

func (pluginGroupRouteRepository) GetByID(context.Context, int64) (*service.PluginInstallation, error) {
	return nil, sql.ErrNoRows
}

func TestPluginGroupRoutesRequireAdminAndWriteStepUp(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	adminUser := service.User{ID: 9, Role: service.RoleAdmin, Status: service.StatusActive, TotpEnabled: true}
	regularUser := service.User{ID: 10, Role: service.RoleUser, Status: service.StatusActive}
	userRepo := &pluginGroupRouteUsers{users: map[int64]service.User{9: adminUser, 10: regularUser}}
	users := service.NewUserService(userRepo, nil, nil, nil)
	credentials := &pluginGroupRouteCredentials{keys: make(map[string]*service.ScopedAdminKey)}
	settings := service.NewSettingService(credentials, nil)
	settings.SetScopedAdminKeyRepository(credentials)
	cfg := &config.Config{JWT: config.JWTConfig{Secret: "plugin-group-route-test-signing-key", ExpireHour: 1}}
	auth := service.NewAuthService(nil, userRepo, nil, nil, cfg, settings, nil, nil, nil, nil, nil, nil, nil)
	regularToken, err := auth.GenerateToken(ctx, &regularUser)
	require.NoError(t, err)
	adminToken, err := auth.GenerateToken(ctx, &adminUser)
	require.NoError(t, err)
	verifiedToken, err := auth.GenerateToken(ctx, &adminUser)
	require.NoError(t, err)
	verifiedClaims, err := auth.ValidateToken(verifiedToken)
	require.NoError(t, err)
	totp := service.NewTotpService(userRepo, nil, &pluginGroupRouteGrants{adminSession: verifiedClaims.SessionID}, settings, nil, nil)
	restrictedKey, _, err := settings.CreateScopedAdminKey(ctx, service.ScopedAdminKeyInput{
		Name: "Group model access", Enabled: true,
		Policy: adminaccess.Policy{Rules: []adminaccess.Rule{{GroupIDs: []int64{9}, Permissions: []string{"groups.models.read", "groups.models.write"}}}},
	}, adminUser.ID)
	require.NoError(t, err)
	fullAccessKey, _, err := settings.CreateScopedAdminKey(ctx, service.ScopedAdminKeyInput{
		Name: "Full access", Enabled: true, ConfirmFullAccess: true, Policy: adminaccess.Policy{FullAccess: true},
	}, adminUser.ID)
	require.NoError(t, err)

	router := gin.New()
	pluginManager := service.NewPluginManager(pluginGroupRouteRepository{}, nil, nil, service.PluginHostInfo{}, nil)
	handlers := &handler.Handlers{Admin: &handler.AdminHandlers{Plugin: admin.NewPluginHandler(pluginManager)}}
	audit := middleware.AuditLogMiddleware(func(c *gin.Context) { c.Next() })
	RegisterAdminRoutes(router.Group("/api/v1"), handlers, middleware.NewAdminAuthMiddleware(auth, users, settings, nil),
		audit, middleware.NewStepUpAuthMiddleware(totp, users, settings), nil, nil)

	for _, test := range []struct {
		name    string
		method  string
		token   string
		key     string
		status  int
		message string
	}{
		{name: "list unauthenticated", method: http.MethodGet, status: http.StatusUnauthorized, message: "UNAUTHORIZED"},
		{name: "write unauthenticated", method: http.MethodPut, status: http.StatusUnauthorized, message: "UNAUTHORIZED"},
		{name: "list as regular user", method: http.MethodGet, token: regularToken, status: http.StatusForbidden, message: "Admin access required"},
		{name: "write as regular user", method: http.MethodPut, token: regularToken, status: http.StatusForbidden, message: "Admin access required"},
		{name: "list with restricted group key", method: http.MethodGet, key: restrictedKey, status: http.StatusForbidden, message: "管理密钥未获此操作权限"},
		{name: "write with restricted group key", method: http.MethodPut, key: restrictedKey, status: http.StatusForbidden, message: "管理密钥未获此操作权限"},
		{name: "list without step-up", method: http.MethodGet, token: adminToken, status: http.StatusNotFound, message: "插件不存在"},
		{name: "write without session grant", method: http.MethodPut, token: adminToken, status: http.StatusForbidden, message: "STEP_UP_REQUIRED"},
		{name: "write with session grant", method: http.MethodPut, token: verifiedToken, status: http.StatusNotFound, message: "插件不存在"},
		{name: "write with full-access key", method: http.MethodPut, key: fullAccessKey, status: http.StatusForbidden, message: "STEP_UP_ADMIN_API_KEY_FORBIDDEN"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := "/api/v1/admin/plugins/7/groups"
			var body string
			if test.method == http.MethodPut {
				path += "/9"
				body = `{"enabled":false}`
			}
			request := httptest.NewRequest(test.method, path, strings.NewReader(body))
			if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			if test.key != "" {
				request.Header.Set("x-api-key", test.key)
			}
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)
			require.Equal(t, test.status, recorder.Code, recorder.Body.String())
			require.Contains(t, recorder.Body.String(), test.message)
		})
	}
}
