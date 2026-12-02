package incidents

import (
	"sync"
	"time"

	"rdkflow/internal/model"
)

type Manager struct {
	mu        sync.RWMutex
	incidents map[string]*model.Incident
	nextID    int
}

type LifecycleState string

const (
	StateDetected       LifecycleState = "detected"
	StateInvestigating  LifecycleState = "investigating"
	StateConfirmed      LifecycleState = "confirmed"
	StateMitigationPending LifecycleState = "mitigation_pending"
	StateMitigating     LifecycleState = "mitigating"
	StateMitigated      LifecycleState = "mitigated"
	StateResolved       LifecycleState = "resolved"
	StateFalsePositive  LifecycleState = "false_positive"
	StateSuppressed     LifecycleState = "suppressed"
	StateReopened       LifecycleState = "reopened"
	StateFailed         LifecycleState = "failed"
)

func New() *Manager {
	return &Manager{
		incidents: map[string]*model.Incident{},
		nextID:    1,
	}
}

func (m *Manager) Create(detection model.Detection) *model.Incident {
	m.mu.Lock()
	defer m.mu.Unlock()

	id := "incident-" + newID()
	now := time.Now().UTC()

	inc := &model.Incident{
		ID:          id,
		Timestamp:   now,
		FirstSeen:   now,
		LastSeen:    now,
		Type:        detection.Type,
		Severity:    detection.Severity,
		Confidence:  detection.Confidence,
		Status:      string(StateDetected),
		Target:      detection.Target,
		TargetPort:  detection.TargetPort,
		Source:      detection.Source,
		Packets:     detection.Packets,
		Bytes:       detection.Bytes,
		PeakPps:     detection.Pps,
		PeakBps:     detection.Bps,
		Proto:       detection.Proto,
		Exporter:    detection.Exporter,
		Message:     detection.Message,
		Evidence:    detection.Evidence,
		Detections:  []model.Detection{detection},
		Timeline: []model.IncidentTimelineEntry{
			{Timestamp: now, Event: "detected", Detail: detection.Message},
		},
		Resolved: false,
	}

	m.incidents[id] = inc
	m.nextID++
	return inc
}

func (m *Manager) Update(id string, detection model.Detection) *model.Incident {
	m.mu.Lock()
	defer m.mu.Unlock()

	inc, ok := m.incidents[id]
	if !ok {
		return nil
	}

	inc.LastSeen = time.Now().UTC()
	inc.Detections = append(inc.Detections, detection)
	inc.Packets += detection.Packets
	inc.Bytes += detection.Bytes
	if detection.Pps > inc.PeakPps {
		inc.PeakPps = detection.Pps
	}
	if detection.Bps > inc.PeakBps {
		inc.PeakBps = detection.Bps
	}
	inc.Timeline = append(inc.Timeline, model.IncidentTimelineEntry{
		Timestamp: now(),
		Event:     "detection_update",
		Detail:    detection.Message,
	})

	return inc
}

func (m *Manager) Resolve(id string) *model.Incident {
	m.mu.Lock()
	defer m.mu.Unlock()

	inc, ok := m.incidents[id]
	if !ok {
		return nil
	}

	inc.Resolved = true
	inc.Status = string(StateResolved)
	inc.LastSeen = time.Now().UTC()
	inc.Timeline = append(inc.Timeline, model.IncidentTimelineEntry{
		Timestamp: inc.LastSeen,
		Event:     "resolved",
		Detail:    "Incident resolved by operator",
	})

	return inc
}

func (m *Manager) FalsePositive(id string) *model.Incident {
	m.mu.Lock()
	defer m.mu.Unlock()

	inc, ok := m.incidents[id]
	if !ok {
		return nil
	}

	inc.Resolved = true
	inc.Status = string(StateFalsePositive)
	inc.LastSeen = time.Now().UTC()
	inc.Timeline = append(inc.Timeline, model.IncidentTimelineEntry{
		Timestamp: inc.LastSeen,
		Event:     "false_positive",
		Detail:    "Incident marked as false positive",
	})

	return inc
}

func (m *Manager) Get(id string) (*model.Incident, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	inc, ok := m.incidents[id]
	return inc, ok
}

func (m *Manager) List() []model.Incident {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]model.Incident, 0, len(m.incidents))
	for _, inc := range m.incidents {
		out = append(out, *inc)
	}
	return out
}

func (m *Manager) Active() []model.Incident {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]model.Incident, 0)
	for _, inc := range m.incidents {
		if !inc.Resolved {
			out = append(out, *inc)
		}
	}
	return out
}

func now() time.Time {
	return time.Now().UTC()
}

func newID() string {
	return time.Now().UTC().Format("20060102150405.000000000")
}
