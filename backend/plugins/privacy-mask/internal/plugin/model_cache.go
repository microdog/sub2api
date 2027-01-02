package plugin

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"time"
	"unsafe"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

const maxPredictionWorkers = maxSessions

var (
	intelBatchGeneration  = inference.Generation("intel")
	nvidiaBatchGeneration = inference.Generation("nvidia")
)

// Cache entries contain only complete native predictions. Each field retains
// every selected model, including its non-nil empty negative result.
type predictionSet struct {
	Results []inference.Result `json:"results"`
}

type predictionUnit struct {
	key   [32]byte
	texts []string
}

type predictionFlight struct {
	done     chan struct{}
	work     *predictionWork
	value    *predictionSet
	err      error
	finished bool
}

type predictionWork struct {
	ctx       context.Context
	cancel    context.CancelFunc
	stop      func() bool
	refs      int
	abandoned bool
}

type predictionRef struct {
	value  *predictionSet
	flight *predictionFlight
}

func writeDigestString(h hash.Hash, value string) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = h.Write(size[:])
	// Hash implementations consume their input synchronously. This view
	// avoids copying potentially multi-megabyte fields solely for hashing.
	_, _ = h.Write(unsafe.Slice(unsafe.StringData(value), len(value)))
}

func predictionKey(req inference.Request, texts []string, key []byte, grouped bool) [32]byte {
	h := hmac.New(sha256.New, key)
	writeDigestString(h, "sub2api/privacy-mask/predictions/v1")
	writeDigestString(h, req.Generation)
	writeDigestString(h, req.Partition)
	for _, name := range req.Models {
		writeDigestString(h, name)
	}
	flags := byte(0)
	if req.Batching {
		flags |= 1
	}
	if grouped {
		flags |= 2
	}
	_, _ = h.Write([]byte{flags, byte(len(req.Models))})
	var count [8]byte
	binary.BigEndian.PutUint64(count[:], uint64(len(texts)))
	_, _ = h.Write(count[:])
	for _, text := range texts {
		writeDigestString(h, text)
	}
	var digest [32]byte
	h.Sum(digest[:0])
	return digest
}

func predictionBytes(value *predictionSet) int {
	size := 24 + len(value.Results)*64
	for _, result := range value.Results {
		size += len(result.Spans) * 24
		for _, spans := range result.Spans {
			size += cap(spans) * 48
			for _, span := range spans {
				size += len(span.Label)
			}
		}
	}
	return size
}

func batchEnd(texts []string, start int) int {
	end, remaining := start, inference.MaxBytes
	for end < len(texts) && end-start < inference.MaxTexts && len(texts[end]) <= remaining {
		remaining -= len(texts[end])
		end++
	}
	return end
}

func (s *modelSession) predict(ctx context.Context, req inference.Request, texts []string, key []byte, shared *sharedPredictions, grouped bool) ([][][]inference.Span, error) {
	// Establish the ordered unique stream first. Cache hits must not change
	// a CPU Guard batch's quantization peers. Texts are only held by this
	// request and any bounded, live inference work.
	unique := make([]string, 0, min(len(texts), inference.MaxTexts))
	positions := make([][]int, 0, cap(unique))
	seen := make(map[string]int)
	for i, text := range texts {
		index, ok := seen[text]
		if !ok {
			index = len(unique)
			seen[text] = index
			unique = append(unique, text)
			positions = append(positions, nil)
		}
		positions[index] = append(positions[index], i)
	}
	output := make([][][]inference.Span, len(texts))
	remaining := inference.MaxSpans
	caching := len(key) != 0
	var units [inference.MaxTexts]predictionUnit
	for start := 0; start < len(unique); {
		end := batchEnd(unique, start)
		batch := unique[start:end]
		count := 1
		switch {
		case !caching:
			units[0] = predictionUnit{texts: batch}
		case grouped:
			units[0] = predictionUnit{key: predictionKey(req, batch, key, true), texts: batch}
		default:
			count = len(batch)
			for i := range batch {
				field := batch[i : i+1]
				units[i] = predictionUnit{key: predictionKey(req, field, key, false), texts: field}
			}
		}
		values, err := s.resolvePredictions(ctx, req, units[:count], caching, shared)
		if err != nil {
			return nil, err
		}
		for i, unit := range units[:count] {
			for field := range unit.texts {
				if !assignPrediction(output, positions[start], values[i], field, &remaining) {
					return nil, &detectError{reason: "prediction_limit"}
				}
				start++
			}
		}
	}
	return output, nil
}

// Count raw spans at every occurrence before any threshold or policy. All
// occurrences of a field can refer to the same immutable model span lists.
func assignPrediction(output [][][]inference.Span, positions []int, value *predictionSet, field int, remaining *int) bool {
	count := 0
	for _, result := range value.Results {
		count += len(result.Spans[field])
	}
	if count > *remaining/len(positions) {
		return false
	}
	*remaining -= count * len(positions)
	if count == 0 {
		return true
	}
	spans := make([][]inference.Span, len(value.Results))
	for model, result := range value.Results {
		spans[model] = result.Spans[field]
	}
	for _, position := range positions {
		output[position] = spans
	}
	return true
}

func (s *modelSession) resolvePredictions(ctx context.Context, req inference.Request, units []predictionUnit, caching bool, shared *sharedPredictions) ([]*predictionSet, error) {
	if !caching {
		values, err := s.scanPredictions(ctx, req, units)
		for _, unit := range units {
			for _, text := range unit.texts {
				inference.RecordLookup(ctx, len(text), false)
			}
		}
		return values, err
	}
	refs := make([]predictionRef, len(units))
	hasSlot := false
	// Reserve all missing fields together, then start their work before
	// waiting on any existing flight. Overlapping sets cannot form a cycle.
	for {
		s.cacheMu.Lock()
		missing := false
		for i, unit := range units {
			refs[i] = predictionRef{}
			if value, ok := s.cache.Get(unit.key); ok {
				refs[i].value = value
			} else if flight := s.flights[unit.key]; flight != nil {
				refs[i].flight = flight
			} else {
				missing = true
			}
		}
		if missing && !hasSlot {
			select {
			case s.slots <- struct{}{}:
				hasSlot = true
			default:
				s.cacheMu.Unlock()
				select {
				case s.slots <- struct{}{}:
					hasSlot = true
					continue
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-s.ctx.Done():
					return nil, &detectError{reason: "model_session_closed"}
				}
			}
		}
		if err := ctx.Err(); err != nil {
			s.cacheMu.Unlock()
			if hasSlot {
				<-s.slots
			}
			return nil, err
		}
		if s.ctx.Err() != nil {
			s.cacheMu.Unlock()
			if hasSlot {
				<-s.slots
			}
			return nil, &detectError{reason: "model_session_closed"}
		}
		var work *predictionWork
		var owned []predictionUnit
		var ownedFlights []*predictionFlight
		var ownedTexts []string
		if missing {
			// Individual callers retain their own timeout. Cancellation of a
			// caller releases its references while other live callers keep
			// this bounded worker alive. Values survive for native metrics.
			workCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
			work = &predictionWork{ctx: workCtx, cancel: cancel}
			work.stop = context.AfterFunc(s.ctx, cancel)
			owned = make([]predictionUnit, 0, len(units))
			ownedFlights = make([]*predictionFlight, 0, len(units))
			// The worker must not retain the caller's full input array if
			// joined work outlives that caller. One block holds only its units.
			ownedTexts = make([]string, 0, max(len(units), len(units[0].texts)))
		}
		for i, unit := range units {
			ref := &refs[i]
			if ref.value != nil {
				s.hits.Add(uint64(len(unit.texts)))
				for _, text := range unit.texts {
					inference.RecordLookup(ctx, len(text), true)
				}
				continue
			}
			if ref.flight == nil {
				ref.flight = &predictionFlight{done: make(chan struct{}), work: work}
				s.flights[unit.key] = ref.flight
				start := len(ownedTexts)
				ownedTexts = append(ownedTexts, unit.texts...)
				unit.texts = ownedTexts[start:len(ownedTexts):len(ownedTexts)]
				owned = append(owned, unit)
				ownedFlights = append(ownedFlights, ref.flight)
			} else {
				s.joined.Add(uint64(len(unit.texts)))
				for _, text := range unit.texts {
					inference.RecordLookup(ctx, len(text), true)
				}
			}
			ref.flight.work.refs++
		}
		s.cacheMu.Unlock()
		if missing {
			go s.runPredictions(work, req, owned, ownedFlights, shared)
		} else if hasSlot {
			<-s.slots
		}
		break
	}
	defer s.releasePredictions(refs)
	values := make([]*predictionSet, len(refs))
	for i, ref := range refs {
		if ref.value != nil {
			values[i] = ref.value
			continue
		}
		select {
		case <-ref.flight.done:
			if ref.flight.err != nil {
				return nil, ref.flight.err
			}
			values[i] = ref.flight.value
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.ctx.Done():
			return nil, &detectError{reason: "model_session_closed"}
		}
	}
	return values, nil
}

func (s *modelSession) releasePredictions(refs []predictionRef) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	for _, ref := range refs {
		if ref.flight == nil || ref.flight.finished {
			continue
		}
		work := ref.flight.work
		work.refs--
		if work.refs == 0 {
			work.abandoned = true
			work.cancel()
			// Remove abandoned work immediately. A later caller must not
			// join a canceled computation, even if a kernel is still exiting.
			for key, flight := range s.flights {
				if flight.work == work {
					delete(s.flights, key)
				}
			}
		}
	}
}

func (s *modelSession) runPredictions(work *predictionWork, req inference.Request, units []predictionUnit, flights []*predictionFlight, shared *sharedPredictions) {
	defer func() {
		work.stop()
		work.cancel()
		<-s.slots
	}()
	values := make([]*predictionSet, len(units))
	missing := make([]predictionUnit, 0, len(units))
	indices := make([]int, 0, len(units))
	for i, unit := range units {
		if shared != nil {
			values[i] = shared.get(work.ctx, req, unit)
		}
		if values[i] == nil {
			missing = append(missing, unit)
			indices = append(indices, i)
			s.misses.Add(uint64(len(unit.texts)))
		} else {
			s.shared.Add(uint64(len(unit.texts)))
		}
		for _, text := range unit.texts {
			inference.RecordLookup(work.ctx, len(text), values[i] != nil)
		}
	}
	var err error
	if len(missing) > 0 {
		var scanned []*predictionSet
		scanned, err = s.scanPredictions(work.ctx, req, missing)
		if err == nil {
			for i, index := range indices {
				values[index] = scanned[i]
				if shared != nil && work.ctx.Err() == nil {
					shared.put(work.ctx, missing[i], scanned[i])
				}
			}
		}
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	for i, flight := range flights {
		if s.flights[units[i].key] == flight {
			delete(s.flights, units[i].key)
		}
		flight.err = err
		if work.ctx.Err() != nil || work.abandoned {
			flight.err = masking.ErrDetection
		}
		if flight.err == nil {
			flight.value = values[i]
			s.cache.Put(units[i].key, values[i], predictionBytes(values[i]))
		}
		flight.finished = true
		close(flight.done)
	}
}

func (s *modelSession) scanPredictions(ctx context.Context, req inference.Request, units []predictionUnit) ([]*predictionSet, error) {
	if len(units) == 1 {
		req.Texts = units[0].texts
	} else {
		req.Texts = make([]string, 0, len(units))
		for _, unit := range units {
			req.Texts = append(req.Texts, unit.texts...)
		}
	}
	if err := inference.ValidateRequest(req); err != nil {
		return nil, &detectError{reason: "predict_failed", cause: fmt.Errorf("%w: %w", masking.ErrDetection, err)}
	}
	results, err := s.scanner.Scan(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := inference.ValidateResults(req, results); err != nil {
		return nil, &detectError{reason: "predict_failed", cause: fmt.Errorf("%w: %w", masking.ErrDetection, err)}
	}
	if len(units) == 1 {
		return []*predictionSet{{Results: results}}, nil
	}
	values := make([]*predictionSet, len(units))
	start := 0
	for i, unit := range units {
		value := &predictionSet{Results: make([]inference.Result, len(results))}
		for model, result := range results {
			// Copy the outer slice so a small cache entry cannot retain an
			// entire batch's array of span-list headers.
			spans := make([][]inference.Span, len(unit.texts))
			copy(spans, result.Spans[start:start+len(unit.texts)])
			value.Results[model] = inference.Result{Model: result.Model, Spans: spans}
		}
		values[i] = value
		start += len(unit.texts)
	}
	return values, nil
}
