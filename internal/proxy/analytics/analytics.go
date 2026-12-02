package analytics

import (
	"sync"
	"time"
)

type Manager struct {
	mu      sync.RWMutex
	stats   *Stats
}

type Stats struct {
	RequestsTotal      uint64     `json:"requests_total"`
	RequestsPerSecond  float64    `json:"requests_per_second"`
	BytesInTotal       uint64     `json:"bytes_in_total"`
	BytesOutTotal      uint64     `json:"bytes_out_total"`
	ActiveConnections  uint64     `json:"active_connections"`
	NewConnections     uint64     `json:"new_connections"`
	ActiveHosts        uint64     `json:"active_hosts"`
	HealthyUpstreams   uint64     `json:"healthy_upstreams"`
	UnhealthyUpstreams uint64     `json:"unhealthy_upstreams"`
	ErrorRate          float64    `json:"error_rate"`
	AvgLatency         float64    `json:"avg_latency_ms"`
	P95Latency         float64    `json:"p95_latency_ms"`
	BlockedRequests    uint64     `json:"blocked_requests"`
	Errors             uint64     `json:"errors"`
	LastUpdated        time.Time  `json:"last_updated"`
}

type requestRecord struct {
	timestamp time.Time
	latency   time.Duration
	status    int
}

func NewManager() *Manager {
	return &Manager{
		stats: &Stats{
			LastUpdated: time.Now(),
		},
	}
}

func (m *Manager) Start() {
	go m.calcRPS()
}

func (m *Manager) Stop() {
}

func (m *Manager) RecordRequest(r interface{}, duration time.Duration, status int) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.stats.RequestsTotal++
	m.stats.NewConnections++
	m.stats.ActiveConnections++
	m.stats.AvgLatency = (m.stats.AvgLatency + float64(duration.Microseconds())/1000.0) / 2.0
	m.stats.LastUpdated = time.Now()
}

func (m *Manager) RecordBlocked(r interface{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stats.BlockedRequests++
}

func (m *Manager) RecordError(r interface{}, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stats.Errors++
}

func (m *Manager) calcRPS() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	var lastTotal uint64
	var lastTime time.Time

	for range ticker.C {
		m.mu.RLock()
		total := m.stats.RequestsTotal
		m.mu.RUnlock()

		if lastTime.IsZero() {
			lastTotal = total
			lastTime = time.Now()
			continue
		}

		elapsed := time.Since(lastTime).Seconds()
		if elapsed > 0 {
			m.mu.Lock()
			m.stats.RequestsPerSecond = float64(total-lastTotal) / elapsed
			m.mu.Unlock()
		}

		lastTotal = total
		lastTime = time.Now()
	}
}

func (m *Manager) Snapshot() *Stats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return &Stats{
		RequestsTotal:      m.stats.RequestsTotal,
		RequestsPerSecond:  m.stats.RequestsPerSecond,
		BytesInTotal:       m.stats.BytesInTotal,
		BytesOutTotal:      m.stats.BytesOutTotal,
		ActiveConnections:  m.stats.ActiveConnections,
		NewConnections:     m.stats.NewConnections,
		ActiveHosts:        m.stats.ActiveHosts,
		HealthyUpstreams:   m.stats.HealthyUpstreams,
		UnhealthyUpstreams: m.stats.UnhealthyUpstreams,
		ErrorRate:          m.stats.ErrorRate,
		AvgLatency:         m.stats.AvgLatency,
		P95Latency:         m.stats.P95Latency,
		BlockedRequests:    m.stats.BlockedRequests,
		Errors:             m.stats.Errors,
		LastUpdated:        m.stats.LastUpdated,
	}
}
