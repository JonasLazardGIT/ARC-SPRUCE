package piop

import (
	"sort"
	"sync"
	"time"
)

// PhaseTiming is a lightweight benchmark-only timing sample.
type PhaseTiming struct {
	Label        string  `json:"label"`
	Milliseconds float64 `json:"ms"`
}

// PhaseMetadata is benchmark-only implementation evidence.
type PhaseMetadata struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// PhaseCounter is a benchmark-only operation count.
type PhaseCounter struct {
	Label string `json:"label"`
	Value int64  `json:"value"`
}

// PhaseRecorder records opt-in benchmark phase timings. It is intentionally
// local to one proof/build/verify run and is not used for transcript material.
type PhaseRecorder struct {
	mu       sync.Mutex
	entries  []PhaseTiming
	metadata map[string]string
	counters map[string]int64
}

func NewPhaseRecorder() *PhaseRecorder {
	return &PhaseRecorder{}
}

// phaseTimingStart avoids reading the clock on production paths where timing
// instrumentation is disabled. Callers only pass the result to time.Since
// after checking the same recorder is non-nil.
func phaseTimingStart(recorder *PhaseRecorder) time.Time {
	if recorder == nil {
		return time.Time{}
	}
	return time.Now()
}

func (r *PhaseRecorder) RecordDuration(label string, d time.Duration) {
	if r == nil || label == "" || d <= 0 {
		return
	}
	r.mu.Lock()
	r.entries = append(r.entries, PhaseTiming{
		Label:        label,
		Milliseconds: float64(d.Nanoseconds()) / 1e6,
	})
	r.mu.Unlock()
}

// RecordMetadata records one stable implementation identity. Repeating the
// same key and value is permitted; conflicting values remain visible.
func (r *PhaseRecorder) RecordMetadata(key, value string) {
	if r == nil || key == "" || value == "" {
		return
	}
	r.mu.Lock()
	if r.metadata == nil {
		r.metadata = make(map[string]string)
	}
	if previous := r.metadata[key]; previous != "" && previous != value {
		r.metadata[key] = previous + "," + value
	} else {
		r.metadata[key] = value
	}
	r.mu.Unlock()
}

// RecordCount accumulates a nonnegative implementation count.
func (r *PhaseRecorder) RecordCount(label string, value int64) {
	if r == nil || label == "" || value < 0 {
		return
	}
	r.mu.Lock()
	if r.counters == nil {
		r.counters = make(map[string]int64)
	}
	r.counters[label] += value
	r.mu.Unlock()
}

func (r *PhaseRecorder) Snapshot() []PhaseTiming {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]PhaseTiming, len(r.entries))
	copy(out, r.entries)
	return out
}

func (r *PhaseRecorder) MetadataSnapshot() []PhaseMetadata {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]PhaseMetadata, 0, len(r.metadata))
	for key, value := range r.metadata {
		out = append(out, PhaseMetadata{Key: key, Value: value})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func (r *PhaseRecorder) CounterSnapshot() []PhaseCounter {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]PhaseCounter, 0, len(r.counters))
	for label, value := range r.counters {
		out = append(out, PhaseCounter{Label: label, Value: value})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}
