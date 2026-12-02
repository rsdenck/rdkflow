package upstream

import (
	"sync"
	"time"
)

type Upstream struct {
	Name      string        `json:"name"`
	URL       string        `json:"url"`
	Weight    int           `json:"weight"`
	MaxConns  int           `json:"max_conns"`
	Healthy   bool          `json:"healthy"`
	LastCheck time.Time     `json:"last_check"`
	FailCount int           `json:"fail_count"`
	mu        sync.RWMutex
}

type Manager struct {
	mu        sync.RWMutex
	upstreams map[string]*Upstream
}

func NewManager() *Manager {
	return &Manager{
		upstreams: make(map[string]*Upstream),
	}
}

func (m *Manager) Add(name, url string, weight, maxConns int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.upstreams[name] = &Upstream{
		Name:     name,
		URL:      url,
		Weight:   weight,
		MaxConns: maxConns,
		Healthy:  true,
	}
}

func (m *Manager) Get(name string) (*Upstream, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.upstreams[name]
	return u, ok
}

func (m *Manager) List() []*Upstream {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Upstream, 0, len(m.upstreams))
	for _, u := range m.upstreams {
		out = append(out, u)
	}
	return out
}

func (m *Manager) SetHealth(name string, healthy bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.upstreams[name]; ok {
		u.Healthy = healthy
		u.LastCheck = time.Now()
		if healthy {
			u.FailCount = 0
		} else {
			u.FailCount++
		}
	}
}
