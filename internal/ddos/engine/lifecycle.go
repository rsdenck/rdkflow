package engine

import (
	"log"
	"sync"
	"time"
)

type Lifecycle struct {
	engine   *Engine
	pipeline *Pipeline
	running  bool
	mu       sync.Mutex
}

func NewLifecycle(eng *Engine, pipe *Pipeline) *Lifecycle {
	return &Lifecycle{engine: eng, pipeline: pipe}
}

func (l *Lifecycle) Start() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.running {
		return
	}
	l.engine.Start()
	l.pipeline.Start()
	l.running = true
	log.Printf("ddos lifecycle started")
}

func (l *Lifecycle) Stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.running {
		return
	}
	l.pipeline.Stop()
	l.engine.Stop()
	l.running = false
	log.Printf("ddos lifecycle stopped")
}

func (l *Lifecycle) IsRunning() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.running
}

var _ = time.Second
