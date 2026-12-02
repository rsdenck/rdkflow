package engine

import (
	"log"
	"sync"
	"time"

	"rdkflow/internal/ddos/detection"
	"rdkflow/internal/ddos/telemetry"
	"rdkflow/internal/model"
)

var _ = time.Second

type Engine struct {
	mu            sync.RWMutex
	running       bool
	detector      *detection.Detector
	detections    []detection.Detection
	incidents     []model.Incident
	maxDetections int
	maxIncidents  int
	window        time.Duration
}

func New() *Engine {
	return &Engine{
		detector:      detection.New(),
		maxDetections: 10000,
		maxIncidents:  1000,
		window:        10 * time.Second,
	}
}

func (e *Engine) Start() {
	e.mu.Lock()
	e.running = true
	e.mu.Unlock()
	telemetry.SetEngineRunning(true)
	telemetry.Info("ddos engine started")
}

func (e *Engine) Stop() {
	e.mu.Lock()
	e.running = false
	e.mu.Unlock()
	telemetry.SetEngineRunning(false)
	telemetry.Info("ddos engine stopped")
}

func (e *Engine) IsRunning() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.running
}

func (e *Engine) EvaluateFlow(f model.NormalizedFlow) []detection.Detection {
	if !e.IsRunning() {
		return nil
	}

	start := time.Now()
	dets := e.detector.Evaluate(f)
	latency := time.Since(start).Nanoseconds()
	telemetry.SetDetectionLatencyNs(uint64(latency))
	telemetry.IncEventsProcessed(1)

	if len(dets) > 0 {
		e.mu.Lock()
		e.detections = append(e.detections, dets...)
		if len(e.detections) > e.maxDetections {
			e.detections = e.detections[len(e.detections)-e.maxDetections:]
		}
		for _, d := range dets {
			telemetry.Emit(telemetry.EventDetection, "ddos.engine", map[string]interface{}{
				"id":          d.ID,
				"type":        d.Type,
				"severity":    d.Severity,
				"confidence":  d.Confidence,
				"target":      d.Target,
				"source":      d.Source,
				"packets":     d.Packets,
				"bytes":       d.Bytes,
				"pps":         d.Pps,
				"bps":         d.Bps,
			})
		}
		telemetry.IncDetectionsTotal(uint64(len(dets)))
		e.mu.Unlock()
	}
	return dets
}

func (e *Engine) Detections() []detection.Detection {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]detection.Detection, len(e.detections))
	copy(out, e.detections)
	return out
}

func (e *Engine) Incidents() []model.Incident {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]model.Incident, len(e.incidents))
	copy(out, e.incidents)
	return out
}

func (e *Engine) Stats() map[string]interface{} {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return map[string]interface{}{
		"detections_total": len(e.detections),
		"incidents_total":  len(e.incidents),
		"running":          e.running,
	}
}

func init() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
}
