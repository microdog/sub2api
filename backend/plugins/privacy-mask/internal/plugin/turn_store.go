package plugin

import (
	"context"
	"log/slog"
	"sync"

	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
)

const turnLoadWorkers = 16

// turnStore keeps the engine's signed-turn records beside the mappings, sealed
// with the same scoped key and retention. A failure costs the provider's
// prompt cache, not the request, so it is logged and the turn is masked anew.
type turnStore struct {
	*mappingStore
	logger *slog.Logger
}

func (s turnStore) turnKey(id string) string { return s.scope + ".turn." + id }

// LoadTurns reads records concurrently: a long conversation has hundreds.
func (s turnStore) LoadTurns(ids []string) map[string][]byte {
	ctx, cancel := context.WithTimeout(s.ctx, storeTimeout)
	defer cancel()
	var (
		mu      sync.Mutex
		group   sync.WaitGroup
		failed  int
		records = make(map[string][]byte, len(ids))
		queue   = make(chan string)
	)
	for range min(turnLoadWorkers, len(ids)) {
		group.Go(func() {
			for id := range queue {
				record, err := s.loadTurn(ctx, id)
				mu.Lock()
				if err != nil {
					failed++
				} else if record != nil {
					records[id] = record
				}
				mu.Unlock()
			}
		})
	}
	for _, id := range ids {
		queue <- id
	}
	close(queue)
	group.Wait()
	if failed != 0 && s.ctx.Err() == nil {
		s.logger.Warn("privacy_turn_records_unavailable", "operation", "load", "failed", failed, "turns", len(ids))
	}
	return records
}

func (s turnStore) loadTurn(ctx context.Context, id string) ([]byte, error) {
	key := s.turnKey(id)
	response, err := s.client.KVGet(ctx, &pluginv1.KVGetRequest{Namespace: mappingNamespace, Key: key})
	if err != nil || response == nil {
		return nil, errStore
	}
	if !response.Found {
		return nil, nil
	}
	return s.open(key, response.Value)
}

func (s turnStore) SaveTurn(id string, record []byte) {
	if err := s.write(s.turnKey(id), record); err != nil && s.ctx.Err() == nil {
		s.logger.Warn("privacy_turn_records_unavailable", "operation", "save", "failed", 1, "turns", 1)
	}
}
