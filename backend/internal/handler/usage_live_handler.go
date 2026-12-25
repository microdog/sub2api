package handler

import (
	"strconv"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/handler/dto"
	"github.com/Wei-Shaw/sub2api/internal/liverequest"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	middleware2 "github.com/Wei-Shaw/sub2api/internal/server/middleware"

	"github.com/gin-gonic/gin"
)

// Live handles GET /api/v1/usage/live: the caller's own in-flight gateway
// requests plus the short recently finished list.
func (h *UsageHandler) Live(c *gin.Context) {
	subject, ok := middleware2.GetAuthSubjectFromContext(c)
	if !ok {
		response.Unauthorized(c, "User not authenticated")
		return
	}
	filter := liverequest.Filter{UserID: subject.UserID}
	if !parseLiveRequestFilters(c, &filter) {
		return
	}
	h.respondLiveRequests(c, filter)
}

func (h *UsageHandler) respondLiveRequests(c *gin.Context, filter liverequest.Filter) {
	if h.liveRequests == nil {
		response.Success(c, dto.BuildLiveRequests(nil, nil, time.Now()))
		return
	}
	live, recent, err := h.liveRequests.List(c.Request.Context(), filter)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, dto.BuildLiveRequests(live, recent, time.Now()))
}

// parseLiveRequestFilters reads the optional api_key_id/group_id/model filters
// shared by the live endpoints. Filter.UserID is set by the caller for scoping.
func parseLiveRequestFilters(c *gin.Context, filter *liverequest.Filter) bool {
	if raw := strings.TrimSpace(c.Query("api_key_id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id < 0 {
			response.BadRequest(c, "Invalid api_key_id")
			return false
		}
		filter.APIKeyID = id
	}
	if raw := strings.TrimSpace(c.Query("group_id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id < 0 {
			response.BadRequest(c, "Invalid group_id")
			return false
		}
		filter.GroupID = id
	}
	filter.Model = strings.TrimSpace(c.Query("model"))
	return true
}
