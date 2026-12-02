package health

import (
	"log"
	"net/http"
	"sync"
	"time"

	"rdkflow/internal/proxy/upstream"
)

type Manager struct {
	mu     sync.RWMutex
	status map[string]bool
}

func NewManager() *Manager {
	return &Manager{
		status: make(map[string]bool),
	}
}

func (m *Manager) Start(upstreams *upstream.Manager, interval time.Duration) {
	go m.healthLoop(upstreams, interval)
}

func (m *Manager) healthLoop(us *upstream.Manager, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		for _, u := range us.List() {
			m.checkUpstream(us, u)
		}
	}
}

func (m *Manager) checkUpstream(us *upstream.Manager, u *upstream.Upstream) {
	healthy := false
	resp, err := http.Get(u.URL + "/health")
	if err == nil && resp.StatusCode == 200 {
		healthy = true
		resp.Body.Close()
	}

	m.mu.Lock()
	m.status[u.Name] = healthy
	m.mu.Unlock()

	us.SetHealth(u.Name, healthy)
	if !healthy {
		log.Printf("Health check falhou para %s", u.Name)
	}
}

func (m *Manager) IsHealthy(name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status[name]
}

func (m *Manager) Status() map[string]bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]bool, len(m.status))
	for k, v := range m.status {
		out[k] = v
	}
	return out
}

func (m *Manager) Stop() {
	// Nenhum recurso a liberar por enquanto
}
