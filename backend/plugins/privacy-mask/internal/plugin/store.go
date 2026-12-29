package plugin

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
)

const (
	mappingNamespace   = "mappings"
	maxStoredValue     = 256 << 10
	maxResolverLookups = 1024
	storeTimeout       = 5 * time.Second
)

var errStore = errors.New("mapping storage is unavailable or invalid")

type mappingStore struct {
	ctx              context.Context
	client           pluginv1.HostServiceClient
	scope            string
	shapeKey         []byte
	cacheKey         []byte
	partition        string
	aead             cipher.AEAD
	ttl              int64
	lookups          int
	replayedMappings map[string]struct{}
}

func deriveKey(key []byte, domain string, identity *pluginv1.ContentRequestStart) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("sub2api/privacy-mask/v1/" + domain + "\x00"))
	var tuple [24]byte
	binary.BigEndian.PutUint64(tuple[0:8], uint64(identity.UserId))
	binary.BigEndian.PutUint64(tuple[8:16], uint64(identity.ApiKeyId))
	binary.BigEndian.PutUint64(tuple[16:24], uint64(identity.GroupId))
	_, _ = mac.Write(tuple[:])
	return mac.Sum(nil)
}

func newMappingStore(ctx context.Context, client pluginv1.HostServiceClient, config *settings, identity *pluginv1.ContentRequestStart) (*mappingStore, []byte, error) {
	if client == nil {
		return nil, nil, errStore
	}
	block, err := aes.NewCipher(deriveKey(config.key, "encryption", identity))
	if err != nil {
		return nil, nil, errStore
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, errStore
	}
	store := &mappingStore{
		ctx: ctx, client: client, aead: aead,
		scope:    hex.EncodeToString(deriveKey(config.key, "storage", identity)),
		shapeKey: deriveKey(config.key, "shape-storage", identity),
		ttl:      config.config.MappingTTLSeconds,
	}
	if config.config.Inference != nil && config.config.CacheMode != "off" {
		store.cacheKey = deriveKey(config.key, "detector-cache", identity)
		store.partition = hex.EncodeToString(deriveKey(config.key, "window-partition", identity))
	}
	return store, deriveKey(config.key, "placeholder", identity), nil
}

func (s *mappingStore) storageKey(placeholder string) (string, error) {
	if masking.IsPlaceholder(placeholder) {
		return s.scope + "." + placeholder, nil
	}
	if !masking.IsKeyAlias(placeholder) {
		return "", errStore
	}
	mac := hmac.New(sha256.New, s.shapeKey)
	_, _ = mac.Write([]byte(placeholder))
	var digest [sha256.Size]byte
	return s.scope + ".key." + hex.EncodeToString(mac.Sum(digest[:0])), nil
}

func (s *mappingStore) persist(mappings map[string]string) error {
	for placeholder, original := range mappings {
		key, err := s.storageKey(placeholder)
		if err != nil || original == "" || !utf8.ValidString(original) || len(original)+1+s.aead.NonceSize()+s.aead.Overhead() > maxStoredValue {
			return errStore
		}
		// The engine snapshot includes mappings resolved from incoming history.
		// A read must not extend an old credential's retention period.
		if _, replayed := s.replayedMappings[key]; replayed {
			continue
		}
		if err := s.write(key, []byte(original)); err != nil {
			return err
		}
	}
	return nil
}

// write seals plaintext for key and stores it for the configured retention.
func (s *mappingStore) write(key string, plaintext []byte) error {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return errStore
	}
	value := append([]byte{1}, nonce...)
	value = s.aead.Seal(value, nonce, plaintext, []byte(key))
	ctx, cancel := context.WithTimeout(s.ctx, storeTimeout)
	defer cancel()
	if _, err := s.client.KVSet(ctx, &pluginv1.KVSetRequest{Namespace: mappingNamespace, Key: key, Value: value, TtlSeconds: s.ttl}); err != nil {
		return errStore
	}
	return nil
}

// open authenticates a stored value against key and decrypts it.
func (s *mappingStore) open(key string, value []byte) ([]byte, error) {
	if len(value) <= 1+s.aead.NonceSize()+s.aead.Overhead() || len(value) > maxStoredValue || value[0] != 1 {
		return nil, errStore
	}
	nonce := value[1 : 1+s.aead.NonceSize()]
	plaintext, err := s.aead.Open(nil, nonce, value[1+s.aead.NonceSize():], []byte(key))
	if err != nil {
		return nil, errStore
	}
	return plaintext, nil
}

func (s *mappingStore) resolve(placeholder string) (string, error) {
	key, err := s.storageKey(placeholder)
	if err != nil {
		return "", errStore
	}
	if s.lookups >= maxResolverLookups {
		return "", errStore
	}
	s.lookups++
	ctx, cancel := context.WithTimeout(s.ctx, storeTimeout)
	defer cancel()
	response, err := s.client.KVGet(ctx, &pluginv1.KVGetRequest{Namespace: mappingNamespace, Key: key})
	if err != nil || response == nil {
		return "", errStore
	}
	if !response.Found {
		return "", nil
	}
	original, err := s.open(key, response.Value)
	if err != nil || !utf8.Valid(original) {
		return "", errStore
	}
	if s.replayedMappings == nil {
		s.replayedMappings = make(map[string]struct{})
	}
	s.replayedMappings[key] = struct{}{}
	return string(original), nil
}
