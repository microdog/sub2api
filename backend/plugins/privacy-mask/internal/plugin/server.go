package plugin

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	hcplugin "github.com/hashicorp/go-plugin"
	"google.golang.org/grpc"
)

const maxSessions = 16

// Server implements the standalone content capability. Every Process call owns
// its engine and mapping cache. Configuration snapshots are immutable.
type Server struct {
	pluginv1.UnimplementedContentPluginServer
	config     atomic.Pointer[settings]
	configMu   sync.Mutex
	hostMu     sync.RWMutex
	broker     *hcplugin.GRPCBroker
	connection *grpc.ClientConn
	host       pluginv1.HostServiceClient
	sessions   chan struct{}
	active     atomic.Int64
	completed  atomic.Int64
	blocked    atomic.Int64
	failed     atomic.Int64
	canceled   atomic.Int64
	hits       atomic.Int64
	unresolved atomic.Int64
	rules      *masking.RuleCache
	logger     *slog.Logger
}

func New() *Server {
	return &Server{sessions: make(chan struct{}, maxSessions), rules: masking.NewRuleCache(), logger: newLogger()}
}

func (s *Server) SetHostBroker(broker *hcplugin.GRPCBroker) {
	s.hostMu.Lock()
	defer s.hostMu.Unlock()
	s.broker = broker
}

func (s *Server) hostClient() pluginv1.HostServiceClient {
	s.hostMu.RLock()
	defer s.hostMu.RUnlock()
	return s.host
}

func (s *Server) GetInfo(context.Context, *pluginv1.GetInfoRequest) (*pluginv1.GetInfoResponse, error) {
	return &pluginv1.GetInfoResponse{
		PluginId: ID, PluginVersion: Version, ProtocolVersion: pluginv1.ProtocolVersion,
		ContentApiVersion: pluginv1.ContentAPIVersion, Capabilities: []string{capability},
	}, nil
}

func (s *Server) status() string {
	mode, state := "rules", "off"
	var models []string
	var hits, misses, joined, shared uint64
	if cfg := s.config.Load(); cfg != nil && cfg.models != nil {
		mode, state, models = cfg.config.Inference.Mode, *cfg.models.state.Load(), cfg.models.names
		hits, misses, joined, shared = cfg.models.cacheStats()
	}
	value, _ := json.Marshal(map[string]any{
		"cache_hits": hits, "cache_misses": misses, "cache_joined": joined, "cache_shared": shared,
		"inference_mode": mode, "inference_state": state, "models": models,
		"config_ready": s.config.Load() != nil,
		"host_ready":   s.hostClient() != nil,
		"active":       s.active.Load(), "completed": s.completed.Load(),
		"blocked": s.blocked.Load(), "failed": s.failed.Load(), "canceled": s.canceled.Load(),
		"hits": s.hits.Load(), "unresolved": s.unresolved.Load(),
	})
	return string(value)
}

func (s *Server) Health(context.Context, *pluginv1.HealthRequest) (*pluginv1.HealthResponse, error) {
	ready := s.config.Load() != nil && s.hostClient() != nil
	message := "Privacy masking is ready"
	if cfg := s.config.Load(); cfg != nil && cfg.models != nil {
		switch *cfg.models.state.Load() {
		case "unavailable":
			message = "Inference unavailable. Requests that require it are rejected."
		case "untested", "loading":
			message = "Privacy plugin running. Model readiness has not yet been confirmed."
		}
	}
	if !ready {
		message = "Save configuration and connect host mapping storage before enabling privacy masking"
	}
	return &pluginv1.HealthResponse{Healthy: ready, Message: message, StatusJson: s.status()}, nil
}

func (s *Server) ValidateConfig(_ context.Context, request *pluginv1.ValidateConfigRequest) (*pluginv1.ValidateConfigResponse, error) {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	config, err := parseConfig(request.GetConfigJson(), s.config.Load(), true)
	if err != nil {
		return &pluginv1.ValidateConfigResponse{Message: err.Error()}, nil
	}
	raw, err := json.Marshal(config.config)
	if err != nil {
		return &pluginv1.ValidateConfigResponse{Message: "Unable to normalize configuration"}, nil
	}
	return &pluginv1.ValidateConfigResponse{Valid: true, NormalizedConfigJson: raw}, nil
}

func (s *Server) ApplyConfig(_ context.Context, request *pluginv1.ApplyConfigRequest) (*pluginv1.ApplyConfigResponse, error) {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	config, err := parseConfig(request.GetConfigJson(), s.config.Load(), false)
	if err != nil {
		return &pluginv1.ApplyConfigResponse{Message: err.Error()}, nil
	}
	config.configureModels(s.config.Load())
	s.config.Store(config)
	return &pluginv1.ApplyConfigResponse{Applied: true}, nil
}

func (s *Server) InitHostServices(ctx context.Context, request *pluginv1.InitHostServicesRequest) (*pluginv1.InitHostServicesResponse, error) {
	s.hostMu.Lock()
	defer s.hostMu.Unlock()
	if s.host != nil {
		return &pluginv1.InitHostServicesResponse{Ready: true}, nil
	}
	if request == nil || request.HostServiceApiVersion < 1 || request.HostServiceId == 0 || s.broker == nil {
		return &pluginv1.InitHostServicesResponse{Message: "Host mapping storage broker is required"}, nil
	}
	connection, err := s.broker.Dial(request.HostServiceId)
	if err != nil {
		return &pluginv1.InitHostServicesResponse{Message: "Unable to connect host mapping storage"}, nil
	}
	if ctx.Err() != nil {
		_ = connection.Close()
		return nil, ctx.Err()
	}
	s.connection = connection
	s.host = pluginv1.NewHostServiceClient(connection)
	return &pluginv1.InitHostServicesResponse{Ready: true}, nil
}

func (s *Server) TestConfig(ctx context.Context, request *pluginv1.TestConfigRequest) (*pluginv1.TestConfigResponse, error) {
	started := time.Now()
	result := &pluginv1.TestConfigResponse{}
	defer func() {
		result.LatencyMs = time.Since(started).Milliseconds()
		result.StatusJson = s.status()
	}()
	config, err := parseConfig(request.GetConfigJson(), s.config.Load(), false)
	if err != nil {
		result.Message = err.Error()
		return result, nil
	}
	if config.config.Inference != nil {
		// The host validates and applies the saved candidate before this RPC.
		active := s.config.Load()
		target := config.config.Inference
		if active == nil || active.models == nil || active.config.Inference.Mode != target.Mode ||
			active.config.Inference.CPUThreads != target.CPUThreads || active.config.Inference.TimeoutMS != target.TimeoutMS ||
			active.config.Inference.Batching != target.Batching || active.config.CacheMode != config.config.CacheMode ||
			!maps.Equal(active.config.Inference.Models, target.Models) {
			result.Message = "Apply the model configuration before testing it"
			return result, nil
		}
		if _, err := active.detect(ctx, []string{"Please contact Jane Doe at jane@example.org.", "请联系张伟。"}, nil); err != nil {
			result.Message = "Inference failed. Check the selected models and deployment settings."
			return result, nil
		}
	}
	store, scope, err := newMappingStore(ctx, s.hostClient(), config, &pluginv1.ContentRequestStart{})
	if err != nil {
		result.Message = "Host mapping storage is unavailable"
		return result, nil
	}
	engine, err := masking.NewEngineWithPlaceholderTag(scope, nil, config.config.placeholderTag())
	if err != nil {
		result.Message = "Unable to initialize the storage test"
		return result, nil
	}
	// Use a unique value so concurrent tests can delete their own mappings.
	probe := rand.Text()
	masked, err := engine.MaskJSON([]byte(`"`+probe+`"`), "text", masking.Policy{Words: []string{probe}})
	var placeholder string
	if err != nil || json.Unmarshal(masked.Body, &placeholder) != nil || !masking.IsPlaceholder(placeholder) {
		result.Message = "Unable to initialize the storage test"
		return result, nil
	}
	store.ttl = 60
	if err = store.persist(engine.Mappings()); err == nil {
		var restored string
		restored, err = store.resolve(placeholder)
		if restored != probe {
			err = errStore
		}
	}
	key, _ := store.storageKey(placeholder)
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	_, cleanupErr := store.client.KVDelete(cleanupCtx, &pluginv1.KVDeleteRequest{Namespace: mappingNamespace, Key: key})
	cancel()
	if err != nil || cleanupErr != nil {
		result.Message = "Encrypted mapping storage round-trip failed"
		return result, nil
	}
	result.Success = true
	result.Message = "Policy validated and encrypted mapping storage round-trip passed"
	if config.config.Inference != nil {
		result.Message = "Model inference and encrypted mapping storage tests passed"
	}
	return result, nil
}
