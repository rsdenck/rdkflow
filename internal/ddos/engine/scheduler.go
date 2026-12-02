package engine

import (
	"sync"
	"time"

	"rdkflow/internal/model"
)

type Scheduler struct {
	engine   *Engine
	interval time.Duration
	running  bool
	mu       sync.Mutex
	stop     chan struct{}
}

func NewScheduler(eng *Engine, interval time.Duration) *Scheduler {
	return &Scheduler{engine: eng, interval: interval, stop: make(chan struct{})}
}

func (s *Scheduler) Start() {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.mu.Unlock()
	go s.run()
}

func (s *Scheduler) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	s.mu.Unlock()
	close(s.stop)
}

func (s *Scheduler) run() {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.engine.EvaluateFlow(model.NormalizedFlow{})
		case <-s.stop:
			return
		}
	}
}
