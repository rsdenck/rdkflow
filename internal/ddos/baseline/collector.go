package baseline

import (
	"math"
	"sync"
	"time"

	"rdkflow/internal/model"
)

type Collector struct {
	mu       sync.RWMutex
	manager  *Manager
	samples  map[string][]float64
	maxSamples int
}

func NewCollector(m *Manager) *Collector {
	return &Collector{
		manager:    m,
		samples:    map[string][]float64{},
		maxSamples: 1000,
	}
}

func (c *Collector) Collect(f model.NormalizedFlow) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Collect bytes per source IP
	key := f.SrcAddr + ":bytes"
	c.samples[key] = append(c.samples[key], float64(f.Bytes))
	if len(c.samples[key]) > c.maxSamples {
		c.samples[key] = c.samples[key][1:]
	}

	// Collect packets per destination
	key2 := f.DstAddr + ":packets"
	c.samples[key2] = append(c.samples[key2], float64(f.Packets))
	if len(c.samples[key2]) > c.maxSamples {
		c.samples[key2] = c.samples[key2][1:]
	}

	// Update baselines periodically
	if len(c.samples[key])%10 == 0 {
		avg := average(c.samples[key])
		c.manager.Update("per_source", "bytes", f.SrcAddr, avg)
	}

	if len(c.samples[key2])%10 == 0 {
		avg := average(c.samples[key2])
		c.manager.Update("per_destination", "packets", f.DstAddr, avg)
	}
}

func average(samples []float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	var sum float64
	for _, s := range samples {
		sum += s
	}
	return sum / float64(len(samples))
}

func (c *Collector) GetBaseline(dim, field, value string) (float64, float64, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.manager.GetEWMAAndStdDev(dim, field, value)
}

var _ = math.Sqrt
var _ = time.Second
