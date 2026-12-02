package engine

import (
	"rdkflow/internal/model"
)

type Worker struct {
	id      int
	engine  *Engine
	input   chan model.NormalizedFlow
	running bool
}

func NewWorker(id int, eng *Engine, input chan model.NormalizedFlow) *Worker {
	return &Worker{id: id, engine: eng, input: input}
}

func (w *Worker) Start() {
	w.running = true
	go w.run()
}

func (w *Worker) Stop() {
	w.running = false
}

func (w *Worker) run() {
	for f := range w.input {
		w.engine.EvaluateFlow(f)
	}
}
