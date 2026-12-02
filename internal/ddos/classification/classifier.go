package classification

import (
	"math"
	"sync"
)

type Classifier struct {
	mu      sync.RWMutex
	rules   []Rule
}

type Rule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`        // udp_flood, icmp_flood, tcp_syn_flood, amplification, etc.
	Condition   string    `json:"condition"`   // pps > threshold, ratio > X, etc.
	Severity    string    `json:"severity"`    // critical, high, medium, low, info
	Confidence  float64   `json:"confidence"`  // base confidence
	Weight      float64   `json:"weight"`      // contribution weight
	Enabled     bool      `json:"enabled"`
}

type ClassificationResult struct {
	Type        string    `json:"type"`
	SubType     string    `json:"sub_type"`
	Severity    string    `json:"severity"`
	Confidence  float64   `json:"confidence"`
	Score       float64   `json:"score"`
	Evidence    string    `json:"evidence"`
	Rules       []Rule    `json:"rules,omitempty"`
}

func New() *Classifier {
	return &Classifier{
		rules: defaultRules(),
	}
}

func defaultRules() []Rule {
	return []Rule{
		{ID: "r1", Name: "UDP Flood", Type: "udp_flood", Condition: "pps > 5000", Severity: "critical", Confidence: 0.85, Weight: 1.0, Enabled: true},
		{ID: "r2", Name: "ICMP Flood", Type: "icmp_flood", Condition: "pps > 2000", Severity: "medium", Confidence: 0.75, Weight: 0.8, Enabled: true},
		{ID: "r3", Name: "TCP SYN Flood", Type: "tcp_syn_flood", Condition: "syn_pps > 2000", Severity: "high", Confidence: 0.80, Weight: 0.9, Enabled: true},
		{ID: "r4", Name: "Amplification", Type: "amplification", Condition: "ratio > 10", Severity: "high", Confidence: 0.80, Weight: 0.9, Enabled: true},
		{ID: "r5", Name: "Behavioral Anomaly", Type: "traffic_anomaly", Condition: "z_score > 3", Severity: "medium", Confidence: 0.65, Weight: 0.6, Enabled: true},
	}
}

func (c *Classifier) Classify(detections []Detection) []ClassificationResult {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var results []ClassificationResult
	typeCounts := map[string]int{}
	typeMaxConf := map[string]float64{}
	typeMaxScore := map[string]float64{}
	typeEvidence := map[string]string{}

	for _, d := range detections {
		typeCounts[d.Type]++
		if d.Confidence > typeMaxConf[d.Type] {
			typeMaxConf[d.Type] = d.Confidence
		}
		if d.Score > typeMaxScore[d.Type] {
			typeMaxScore[d.Type] = d.Score
		}
		if typeEvidence[d.Type] == "" {
			typeEvidence[d.Type] = d.Evidence
		} else {
			typeEvidence[d.Type] += "; " + d.Evidence
		}
	}

	for t, count := range typeCounts {
		sev := severityFor(t, typeMaxConf[t])
		conf := math.Min(typeMaxConf[t] + math.Min(float64(count)/10.0, 0.15), 1.0)
		score := math.Min(typeMaxScore[t] + float64(count)*0.5, 10.0)

		results = append(results, ClassificationResult{
			Type:        t,
			SubType:     subtypeFor(t),
			Severity:    sev,
			Confidence:  conf,
			Score:       score,
			Evidence:    typeEvidence[t],
			Rules:       rulesFor(t),
		})
	}

	return results
}

func severityFor(t string, conf float64) string {
	switch t {
	case "udp_flood":
		if conf > 0.8 {
			return "critical"
		}
		return "high"
	case "tcp_syn_flood":
		return "high"
	case "amplification":
		return "high"
	case "icmp_flood":
		return "medium"
	case "traffic_anomaly":
		if conf > 0.8 {
			return "high"
		}
		return "medium"
	default:
		return "low"
	}
}

func subtypeFor(t string) string {
	switch t {
	case "udp_flood":
		return "volumetric"
	case "icmp_flood":
		return "volumetric"
	case "tcp_syn_flood", "tcp_ack_flood", "tcp_rst_flood":
		return "protocol"
	case "amplification":
		return "amplification"
	case "traffic_anomaly":
		return "behavioral"
	default:
		return "unknown"
	}
}

func rulesFor(t string) []Rule {
	return []Rule{}
}

type Detection struct {
	ID          string    `json:"id"`
	Timestamp   string    `json:"timestamp"`
	Type        string    `json:"type"`
	SubType     string    `json:"sub_type"`
	Severity    string    `json:"severity"`
	Confidence  float64   `json:"confidence"`
	Score       float64   `json:"score"`
	Target      string    `json:"target"`
	Source      string    `json:"source"`
	Packets     uint64    `json:"packets"`
	Bytes       uint64    `json:"bytes"`
	Pps         float64   `json:"pps"`
	Bps         float64   `json:"bps"`
	Message     string    `json:"message"`
	Evidence    string    `json:"evidence"`
}

var _ = math.Max
