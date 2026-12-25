package plugin

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Preview operates on one plain-text field. Neither the active configuration
// nor its mapping key, host storage, caches and gateway counters participate.
func (s *Server) Preview(ctx context.Context, req *pluginv1.ContentPreviewRequest) (*pluginv1.ContentPreviewResponse, error) {
	text := req.GetText()
	if text == "" || len(text) > 16<<10 || !utf8.ValidString(text) || len(req.GetConfigJson()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "Provide a draft and up to 16 KiB of sample text")
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	draft, err := parseConfig(req.GetConfigJson(), nil, true)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "Invalid privacy preview configuration")
	}
	// Even a supplied mapping key must not make preview output predictable
	// across administrators, requests or production traffic.
	var scope [32]byte
	if _, err := rand.Read(scope[:]); err != nil {
		return nil, status.Error(codes.Unavailable, "Preview unavailable")
	}
	engine, err := masking.NewEngineWithPlaceholderTag(scope[:], nil, draft.config.placeholderTag())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "Invalid preview placeholder settings")
	}
	if inference := draft.config.Inference; inference != nil {
		if inference.Mode == "external" && !req.GetAllowExternal() {
			return nil, status.Error(codes.PermissionDenied, "External preview requires explicit confirmation")
		}
		draft.configureModels(nil)
		defer draft.models.cancel()
		engine.SetDetector(func(texts []string) ([][]masking.Detection, error) {
			detections, err := draft.detect(ctx, texts, nil)
			if err != nil {
				s.logInferenceFailure(ctx, "preview", err)
			}
			return detections, err
		})
	}
	// A preview has no surrounding wire protocol or system instructions.
	input, err := json.Marshal(text)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "Invalid preview text")
	}
	result, err := engine.MaskJSON(input, "text", draft.config.Policy)
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	if errors.Is(err, masking.ErrDetection) {
		return nil, status.Error(codes.Unavailable, "Preview inference failed")
	}
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "Preview exceeds masking limits")
	}
	reply := &pluginv1.ContentPreviewResponse{Blocked: result.Blocked, Hits: contentHits(result.Hits)}
	if !result.Blocked {
		if err := json.Unmarshal(result.Body, &reply.Text); err != nil || len(reply.Text) > 256<<10 {
			return nil, status.Error(codes.ResourceExhausted, "Preview result exceeds the output limit")
		}
	}
	return reply, nil
}

func contentHits(hits []masking.Hit) []*pluginv1.ContentHit {
	out := make([]*pluginv1.ContentHit, len(hits))
	for i, hit := range hits {
		out[i] = &pluginv1.ContentHit{Kind: hit.Kind, Action: hit.Action, Count: int64(hit.Count)}
	}
	return out
}
