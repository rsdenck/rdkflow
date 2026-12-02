package engine

import (
	"sync"

	"rdkflow/internal/ddos/telemetry"
	"rdkflow/internal/model"
)

type Pipeline struct {
	engine   *Engine
	input    chan model.NormalizedFlow
	workers  int
	running  bool
	mu       sync.RWMutex
}

func NewPipeline(eng *Engine, workers int) *Pipeline {
	return &Pipeline{
		engine: eng,
		input:  make(chan model.NormalizedFlow, 5000),
		workers: workers,
	}
}

func (p *Pipeline) Start() {
	p.mu.Lock()
	p.running = true
	p.mu.Unlock()
	telemetry.Info("ddos pipeline started with %d workers", p.workers)
	for i := 0; i < p.workers; i++ {
		go p.worker(i)
	}
}

func (p *Pipeline) Stop() {
	p.mu.Lock()
	p.running = false
	p.mu.Unlock()
	close(p.input)
	telemetry.Info("ddos pipeline stopped")
}

func (p *Pipeline) Submit(f model.NormalizedFlow) {
	p.mu.RLock()
	running := p.running
	p.mu.RUnlock()
	if !running {
		return
	}
	select {
	case p.input <- f:
	default:
		telemetry.IncEventsProcessed(1)
	}
}

func (p *Pipeline) worker(id int) {
	for f := range p.input {
		p.engine.EvaluateFlow(f)
		telemetry.SetPipelineQueueDepth(uint64(len(p.input)))
	}
}

func (p *Pipeline) QueueDepth() uint64 {
	return uint64(len(p.input))
}
