package security

import (
	"net/http"
	"sync"
	"time"
)

type Manager struct {
	mu   sync.RWMutex
	rules []Rule
	clients map[string]*clientTracker
}

type Rule struct {
	ID      string `json:"id"`
	Type    string `json:"type"` // rate_limit, block_ip, allow_ip, block_country
	Value   string `json:"value"`
	Limit   int    `json:"limit"`
	Window  int    `json:"window"`
	Action  string `json:"action"`
}

type clientTracker struct {
	requests []time.Time
	blocked  bool
}

func NewManager() *Manager {
	return &Manager{
		rules:    make([]Rule, 0),
		clients:  make(map[string]*clientTracker),
	}
}

func (m *Manager) LoadRules(rules []Rule) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rules = rules
}

func (m *Manager) Allow(r *http.Request) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	clientIP := clientIP(r)

	// Verifica regras de bloqueio
	for _, rule := range m.rules {
		switch rule.Type {
		case "block_ip":
			if rule.Value == clientIP || rule.Value == "*" {
				return false
			}
		case "rate_limit":
			if !m.checkRateLimit(clientIP, rule) {
				return false
			}
		}
	}

	return true
}

func (m *Manager) checkRateLimit(ip string, rule Rule) bool {
	now := time.Now()
	windowStart := now.Add(-time.Duration(rule.Window) * time.Second)

	tracker, ok := m.clients[ip]
	if !ok {
		tracker = &clientTracker{}
		m.clients[ip] = tracker
	}

	// Remove requisições antigas
	validRequests := tracker.requests[:0]
	for _, t := range tracker.requests {
		if t.After(windowStart) {
			validRequests = append(validRequests, t)
		}
	}
	tracker.requests = validRequests

	if len(tracker.requests) >= rule.Limit {
		tracker.blocked = true
		return false
	}

	tracker.requests = append(tracker.requests, now)
	return true
}

func clientIP(r *http.Request) string {
	ip := r.RemoteAddr
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		ip = xff
	}
	return ip
}
