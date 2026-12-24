package routes

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/handler"
	"github.com/Wei-Shaw/sub2api/internal/handler/admin"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestPluginPreviewAdminAuthorizationAndNoStore(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handlers := &handler.Handlers{Admin: &handler.AdminHandlers{Plugin: admin.NewPluginHandler(nil)}}
	router := gin.New()
	adminAuth := middleware.AdminAuthMiddleware(func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.AbortWithStatus(http.StatusForbidden)
	})
	auditLog := middleware.AuditLogMiddleware(func(c *gin.Context) { c.Next() })
	stepUp := middleware.StepUpAuthMiddleware(func(c *gin.Context) { c.Next() })
	RegisterAdminRoutes(router.Group("/api/v1"), handlers, adminAuth, auditLog, stepUp, nil, nil)
	for _, test := range []struct {
		auth string
		want int
	}{
		{want: http.StatusUnauthorized},
		{auth: "Bearer non-admin", want: http.StatusForbidden},
	} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/api/v1/admin/plugins/7/preview", strings.NewReader(`{"config":{},"text":"sample"}`))
		request.Header.Set("Authorization", test.auth)
		router.ServeHTTP(recorder, request)
		require.Equal(t, test.want, recorder.Code)
		require.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
	}
}

func TestPluginPreviewRequiresSameStepUpAsTest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handlers := &handler.Handlers{Admin: &handler.AdminHandlers{Plugin: admin.NewPluginHandler(nil)}}
	router := gin.New()
	stepUp := middleware.StepUpAuthMiddleware(func(c *gin.Context) { c.AbortWithStatus(http.StatusForbidden) })
	registerPluginRoutes(router.Group("/api/v1/admin"), handlers, stepUp)
	for _, operation := range []string{"preview", "test"} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/api/v1/admin/plugins/7/"+operation, strings.NewReader(`{}`))
		router.ServeHTTP(recorder, request)
		require.Equal(t, http.StatusForbidden, recorder.Code)
	}
}
