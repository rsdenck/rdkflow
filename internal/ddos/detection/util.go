package detection

import (
	"math"
	"time"
)

type windowCounter struct {
	packets uint64
	bytes   uint64
	flows   uint64
	start   time.Time
}

type Detection struct {
	ID          string    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	Type        string    `json:"type"`
	SubType     string    `json:"sub_type,omitempty"`
	Severity    string    `json:"severity"`
	Confidence  float64   `json:"confidence"`
	Score       float64   `json:"score"`
	Target      string    `json:"target"`
	TargetPort  uint16    `json:"target_port,omitempty"`
	Source      string    `json:"source,omitempty"`
	SourceASN   uint32    `json:"source_asn,omitempty"`
	DestASN     uint32    `json:"dest_asn,omitempty"`
	Prefix      string    `json:"prefix,omitempty"`
	Packets     uint64    `json:"packets"`
	Bytes       uint64    `json:"bytes"`
	Pps         float64   `json:"pps"`
	Bps         float64   `json:"bps"`
	Flows       uint64    `json:"flows"`
	Proto       uint8     `json:"proto"`
	Exporter    string    `json:"exporter,omitempty"`
	InputIf     uint32    `json:"input_if,omitempty"`
	OutputIf    uint32    `json:"output_if,omitempty"`
	Message     string    `json:"message"`
	Evidence    string    `json:"evidence,omitempty"`
	Resolved    bool      `json:"resolved"`
	IncidentID  string    `json:"incident_id,omitempty"`
}

func newDetection(t, subType, severity string, confidence, score float64, target string, port uint16, src string, srcASN, destASN uint32, prefix string, packets, bytes uint64, pps, bps float64, flows uint64, proto uint8, exporter, inputIf, outputIf string, message, evidence string) Detection {
	return Detection{
		ID:         newID(),
		Timestamp:  time.Now().UTC(),
		Type:       t,
		SubType:    subType,
		Severity:   severity,
		Confidence: confidence,
		Score:      score,
		Target:     target,
		TargetPort: port,
		Source:     src,
		SourceASN:  srcASN,
		DestASN:    destASN,
		Prefix:     prefix,
		Packets:    packets,
		Bytes:      bytes,
		Pps:        pps,
		Bps:        bps,
		Flows:      flows,
		Proto:      proto,
		Exporter:   exporter,
		Message:    message,
		Evidence:   evidence,
	}
}

func newID() string {
	return time.Now().UTC().Format("20060102150405.000000000")
}

func clamp(f, min, max float64) float64 {
	if f < min {
		return min
	}
	if f > max {
		return max
	}
	return f
}

func ppsCalc(packets uint64, elapsed float64) float64 {
	if elapsed <= 0 {
		return 0
	}
	return float64(packets) / elapsed
}

func bpsCalc(bytes uint64, elapsed float64) float64 {
	if elapsed <= 0 {
		return 0
	}
	return float64(bytes) / elapsed
}

func ppsStr(f float64) string {
	if f >= 1000000 {
		return itoa(int(f/1000000)) + "M"
	}
	if f >= 1000 {
		return itoa(int(f/1000)) + "K"
	}
	return itoa(int(f))
}

func ratioStr(f float64) string {
	return itoa(int(f*100)) + "%"
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

var _ = math.Max
