package admin

import (
	"strconv"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/handler/dto"
	"github.com/Wei-Shaw/sub2api/internal/liverequest"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"

	"github.com/gin-gonic/gin"
)

// Live handles GET /api/v1/admin/usage/live: all users' in-flight gateway
// requests plus the short recently finished list, optionally filtered.
func (h *UsageHandler) Live(c *gin.Context) {
	filter := liverequest.Filter{}
	if raw := strings.TrimSpace(c.Query("user_id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id < 0 {
			response.BadRequest(c, "Invalid user_id")
			return
		}
		filter.UserID = id
	}
	if raw := strings.TrimSpace(c.Query("api_key_id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id < 0 {
			response.BadRequest(c, "Invalid api_key_id")
			return
		}
		filter.APIKeyID = id
	}
	if raw := strings.TrimSpace(c.Query("group_id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id < 0 {
			response.BadRequest(c, "Invalid group_id")
			return
		}
		filter.GroupID = id
	}
	filter.Model = strings.TrimSpace(c.Query("model"))

	if h.liveRequests == nil {
		response.Success(c, dto.BuildAdminLiveRequests(nil, nil, time.Now()))
		return
	}
	live, recent, err := h.liveRequests.List(c.Request.Context(), filter)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, dto.BuildAdminLiveRequests(live, recent, time.Now()))
}
