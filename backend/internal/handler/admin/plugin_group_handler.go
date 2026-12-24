package admin

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

const pluginGroupBodyMaxBytes = 1024

func (h *PluginHandler) ListGroups(c *gin.Context) {
	id, ok := pluginIDParam(c)
	if !ok {
		return
	}
	groups, err := h.manager.ListContentPluginGroups(c.Request.Context(), id)
	if err != nil {
		writePluginGroupError(c, err)
		return
	}
	if groups == nil {
		groups = []service.ContentPluginGroup{}
	}
	response.Success(c, groups)
}

func (h *PluginHandler) SetGroupEnabled(c *gin.Context) {
	id, ok := pluginIDParam(c)
	if !ok {
		return
	}
	groupID, err := strconv.ParseInt(c.Param("group_id"), 10, 64)
	if err != nil || groupID <= 0 {
		response.BadRequest(c, "分组 ID 无效")
		return
	}
	enabled, ok := decodePluginGroupEnabled(http.MaxBytesReader(c.Writer, c.Request.Body, pluginGroupBodyMaxBytes))
	if !ok {
		response.BadRequest(c, "插件分组设置参数无效")
		return
	}
	if err := h.manager.SetContentPluginGroupEnabled(c.Request.Context(), id, groupID, enabled); err != nil {
		writePluginGroupError(c, err)
		return
	}
	response.Success(c, gin.H{"group_id": groupID, "enabled": enabled})
}

// Require exactly one field. Struct decoding would also accept duplicate and case-insensitive keys.
func decodePluginGroupEnabled(body io.Reader) (bool, bool) {
	decoder := json.NewDecoder(body)
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false, false
	}
	if token, err := decoder.Token(); err != nil || token != "enabled" {
		return false, false
	}
	token, err := decoder.Token()
	enabled, ok := token.(bool)
	if err != nil || !ok {
		return false, false
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return false, false
	}
	_, err = decoder.Token()
	return enabled, err == io.EOF
}

func writePluginGroupError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrContentGroupUnsupported):
		response.BadRequest(c, "此插件不支持分组设置")
	case errors.Is(err, service.ErrPluginStateChanged):
		response.Error(c, http.StatusConflict, "插件或分组状态已变化，请刷新后重试")
	case errors.Is(err, sql.ErrNoRows), infraerrors.IsNotFound(err):
		response.NotFound(c, "插件不存在")
	default:
		response.InternalError(c, "插件分组设置暂时不可用")
	}
}
