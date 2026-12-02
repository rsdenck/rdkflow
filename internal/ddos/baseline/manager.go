package baseline

import (
	"math"
	"sync"
	"time"

	"rdkflow/internal/model"
)

type Manager struct {
	mu       sync.RWMutex
	baselines map[string]*Baseline
	ewma     *EWMA
	learningPeriod time.Duration
	minSamples int
}

type Baseline struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Field       string    `json:"field"`
	Dimension   string    `json:"dimension"`
	Value       string    `json:"value"`
	EWMA        float64   `json:"ewma"`
	StdDev      float64   `json:"std_dev"`
	Min         float64   `json:"min"`
	Max         float64   `json:"max"`
	Count       uint64    `json:"count"`
	LastUpdated time.Time `json:"last_updated"`
	Learning    bool      `json:"learning"`
}

type EWMA struct {
	alpha float64
	value float64
	init  bool
}

func NewEWMA(alpha float64) *EWMA {
	return &EWMA{alpha: alpha}
}

func (e *EWMA) Update(value float64) float64 {
	if !e.init {
		e.value = value
		e.init = true
		return value
	}
	e.value = e.alpha*value + (1-e.alpha)*e.value
	return e.value
}

func (e *EWMA) Value() float64 {
	return e.value
}

func New() *Manager {
	return &Manager{
		baselines:     map[string]*Baseline{},
		ewma:          NewEWMA(0.1),
		learningPeriod: 24 * time.Hour,
		minSamples:    100,
	}
}

func (m *Manager) Update(dim, field string, value string, sample float64) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := dim + ":" + field + ":" + value
	b, ok := m.baselines[key]
	if !ok {
		b = &Baseline{
			ID:          newID(),
			Name:        field,
			Field:       field,
			Dimension:   dim,
			Value:       value,
			EWMA:        sample,
			Min:         sample,
			Max:         sample,
			Count:       1,
			LastUpdated: time.Now().UTC(),
			Learning:    true,
		}
		m.baselines[key] = b
	} else {
		alpha := 0.1
		b.EWMA = alpha*sample + (1-alpha)*b.EWMA
		if sample < b.Min {
			b.Min = sample
		}
		if sample > b.Max {
			b.Max = sample
		}
		b.Count++
		b.LastUpdated = time.Now().UTC()
		if b.Count >= uint64(m.minSamples) {
			b.Learning = false
		}
		// Approximate std dev
		b.StdDev = math.Sqrt(b.StdDev*b.StdDev + alpha*(sample-b.EWMA)*(sample-b.EWMA))
	}
}

func (m *Manager) Get(dim, field, value string) (*Baseline, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := dim + ":" + field + ":" + value
	b, ok := m.baselines[key]
	return b, ok
}

func (m *Manager) AnomalyScore(dim, field, value string, sample float64) (float64, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := dim + ":" + field + ":" + value
	b, ok := m.baselines[key]
	if !ok || b.Learning || b.StdDev <= 0 {
		return 0, false
	}
	zScore := math.Abs(sample-b.EWMA) / b.StdDev
	return zScore, true
}

func (m *Manager) List() []Baseline {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Baseline, 0, len(m.baselines))
	for _, b := range m.baselines {
		out = append(out, *b)
	}
	return out
}

func newID() string {
	return time.Now().UTC().Format("20060102150405.000000000")
}

var _ = model.NormalizedFlow{}
