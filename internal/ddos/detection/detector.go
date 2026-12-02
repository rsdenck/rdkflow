package detection

import (
	"sync"

	"rdkflow/internal/model"
)

type Detector struct {
	mu        sync.RWMutex
	volumetric *VolumetricDetector
	protocol   *ProtocolDetector
	behavioral *BehavioralDetector
	amplification *AmplificationDetector
	policies   []Policy
}

type Policy struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Enabled     bool      `json:"enabled"`
	Type        string    `json:"type"`
	Field       string    `json:"field"`
	Operator    string    `json:"operator"`
	Threshold   float64   `json:"threshold"`
	For         int       `json:"for"`
	Severity    string    `json:"severity"`
	Confidence  float64   `json:"confidence"`
}

func New() *Detector {
	return &Detector{
		volumetric:    NewVolumetricDetector(),
		protocol:      NewProtocolDetector(),
		behavioral:    NewBehavioralDetector(),
		amplification: NewAmplificationDetector(),
	}
}

func (d *Detector) Evaluate(f model.NormalizedFlow) []Detection {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var detections []Detection

	detections = append(detections, d.volumetric.Evaluate(f)...)
	detections = append(detections, d.protocol.Evaluate(f)...)
	detections = append(detections, d.behavioral.Evaluate(f)...)
	detections = append(detections, d.amplification.Evaluate(f)...)

	return detections
}

func (d *Detector) AddPolicy(p Policy) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.policies = append(d.policies, p)
}

func (d *Detector) Policies() []Policy {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]Policy, len(d.policies))
	copy(out, d.policies)
	return out
}
