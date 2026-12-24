package plugin

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sync"
	"time"

	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

const (
	predictionNamespace = "inference-predictions-v1"
	maxSharedPrediction = 4096
	sharedPredictionTTL = time.Hour
	sharedBudget        = 250 * time.Millisecond
	sharedCallTimeout   = 50 * time.Millisecond
	maxSharedOperations = inference.MaxTexts
)

type storedPrediction struct {
	Expires int64          `json:"expires"`
	Value   *predictionSet `json:"value"`
}

// Each request gets fixed read/write operation and wall-time budgets. Host
// failures disable further host work for that request. Its one inference
// worker performs these calls sequentially, with no per-field goroutines.
type sharedPredictions struct {
	client  pluginv1.HostServiceClient
	aead    cipher.AEAD
	mu      sync.Mutex
	reads   int
	writes  int
	readBy  time.Time
	writeBy time.Time
	failed  bool
	now     func() time.Time
}

func newSharedPredictions(store *mappingStore) *sharedPredictions {
	if store.client == nil {
		return nil
	}
	mac := hmac.New(sha256.New, store.cacheKey)
	_, _ = mac.Write([]byte("sub2api/privacy-mask/prediction-encryption/v1"))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil
	}
	return &sharedPredictions{client: store.client, aead: aead, now: time.Now}
}

func (s *sharedPredictions) callContext(parent context.Context, write bool) (context.Context, context.CancelFunc, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || parent.Err() != nil {
		return nil, nil, false
	}
	count, deadline := &s.reads, &s.readBy
	if write {
		count, deadline = &s.writes, &s.writeBy
	}
	now := time.Now()
	if deadline.IsZero() {
		*deadline = now.Add(sharedBudget)
	}
	if *count >= maxSharedOperations || !now.Before(*deadline) {
		return nil, nil, false
	}
	(*count)++
	ctx, cancel := context.WithDeadline(parent, minTime(*deadline, now.Add(sharedCallTimeout)))
	return ctx, cancel, true
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (s *sharedPredictions) unavailable() {
	s.mu.Lock()
	s.failed = true
	s.mu.Unlock()
}

func sharedPredictionSlot(digest [32]byte) string {
	// One global 16-bit slot space bounds the namespace to 65,536 values.
	// The full 256-bit digest authenticates the ciphertext, so a collision
	// can only cause an inference miss.
	return hex.EncodeToString(digest[:2])
}

func (s *sharedPredictions) get(parent context.Context, req inference.Request, unit predictionUnit) *predictionSet {
	ctx, cancel, ok := s.callContext(parent, false)
	if !ok {
		return nil
	}
	response, err := s.client.KVGet(ctx, &pluginv1.KVGetRequest{Namespace: predictionNamespace, Key: sharedPredictionSlot(unit.key)})
	cancel()
	if err != nil || response == nil {
		s.unavailable()
		return nil
	}
	if !response.Found {
		return nil
	}
	return s.decode(req, unit, response.Value)
}

func (s *sharedPredictions) decode(req inference.Request, unit predictionUnit, ciphertext []byte) *predictionSet {
	prefix := 1 + s.aead.NonceSize()
	if len(ciphertext) <= prefix+s.aead.Overhead() || len(ciphertext) > maxSharedPrediction || ciphertext[0] != 1 {
		return nil
	}
	plaintext, err := s.aead.Open(nil, ciphertext[1:prefix], ciphertext[prefix:], unit.key[:])
	if err != nil {
		return nil
	}
	var stored storedPrediction
	decoder := json.NewDecoder(bytes.NewReader(plaintext))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&stored) != nil || decoder.Decode(new(any)) != io.EOF || stored.Value == nil {
		return nil
	}
	now := s.now()
	if stored.Expires <= now.UnixNano() || stored.Expires > now.Add(sharedPredictionTTL).UnixNano() {
		return nil
	}
	req.Texts = unit.texts
	if inference.ValidateRequest(req) != nil || inference.ValidateResults(req, stored.Value.Results) != nil {
		return nil
	}
	return stored.Value
}

func (s *sharedPredictions) put(parent context.Context, unit predictionUnit, value *predictionSet) {
	plaintext, err := json.Marshal(storedPrediction{Expires: s.now().Add(sharedPredictionTTL).UnixNano(), Value: value})
	prefix := 1 + s.aead.NonceSize()
	size := prefix + len(plaintext) + s.aead.Overhead()
	if err != nil || size > maxSharedPrediction {
		return
	}
	ctx, cancel, ok := s.callContext(parent, true)
	if !ok {
		return
	}
	defer cancel()
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return
	}
	ciphertext := make([]byte, 1, size)
	ciphertext[0] = 1
	ciphertext = append(ciphertext, nonce...)
	ciphertext = s.aead.Seal(ciphertext, nonce, plaintext, unit.key[:])
	_, err = s.client.KVSet(ctx, &pluginv1.KVSetRequest{Namespace: predictionNamespace, Key: sharedPredictionSlot(unit.key), Value: ciphertext, TtlSeconds: int64(sharedPredictionTTL / time.Second)})
	if err != nil {
		s.unavailable()
	}
}
