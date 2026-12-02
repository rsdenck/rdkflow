package telemetry

import (
	"sync"
)

type Metrics struct {
	mu            sync.Mutex
	eventsProcessed uint64
	detectionsTotal   uint64
	incidentsActive   uint64
	baselineUpdates   uint64
	falsePositives    uint64
	mitigationRequests uint64
	mitigationFailures uint64
	detectionLatencyNs uint64
	pipelineQueueDepth  uint64
	engineRunning      bool
}

var metrics = &Metrics{}

func EventsProcessed() uint64 {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	return metrics.eventsProcessed
}

func IncEventsProcessed(n uint64) {
	metrics.mu.Lock()
	metrics.eventsProcessed += n
	metrics.mu.Unlock()
}

func DetectionsTotal() uint64 {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	return metrics.detectionsTotal
}

func IncDetectionsTotal(n uint64) {
	metrics.mu.Lock()
	metrics.detectionsTotal += n
	metrics.mu.Unlock()
}

func IncidentsActive() uint64 {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	return metrics.incidentsActive
}

func SetIncidentsActive(n uint64) {
	metrics.mu.Lock()
	metrics.incidentsActive = n
	metrics.mu.Unlock()
}

func IncBaselineUpdates(n uint64) {
	metrics.mu.Lock()
	metrics.baselineUpdates += n
	metrics.mu.Unlock()
}

func IncFalsePositives(n uint64) {
	metrics.mu.Lock()
	metrics.falsePositives += n
	metrics.mu.Unlock()
}

func IncMitigationRequests(n uint64) {
	metrics.mu.Lock()
	metrics.mitigationRequests += n
	metrics.mu.Unlock()
}

func IncMitigationFailures(n uint64) {
	metrics.mu.Lock()
	metrics.mitigationFailures += n
	metrics.mu.Unlock()
}

func SetDetectionLatencyNs(n uint64) {
	metrics.mu.Lock()
	metrics.detectionLatencyNs = n
	metrics.mu.Unlock()
}

func SetPipelineQueueDepth(n uint64) {
	metrics.mu.Lock()
	metrics.pipelineQueueDepth = n
	metrics.mu.Unlock()
}

func SetEngineRunning(running bool) {
	metrics.mu.Lock()
	metrics.engineRunning = running
	metrics.mu.Unlock()
}

func EngineRunning() bool {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	return metrics.engineRunning
}

func Snapshot() map[string]interface{} {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	return map[string]interface{}{
		"engine_running":          metrics.engineRunning,
		"events_processed_total":  metrics.eventsProcessed,
		"detections_total":        metrics.detectionsTotal,
		"incidents_active":        metrics.incidentsActive,
		"baseline_updates_total":  metrics.baselineUpdates,
		"false_positive_total":    metrics.falsePositives,
		"mitigation_requests":     metrics.mitigationRequests,
		"mitigation_failures":     metrics.mitigationFailures,
		"detection_latency_ns":    metrics.detectionLatencyNs,
		"pipeline_queue_depth":    metrics.pipelineQueueDepth,
	}
}
