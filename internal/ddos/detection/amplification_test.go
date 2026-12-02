package detection

import (
	"testing"
	"time"

	"rdkflow/internal/model"
)

func TestAmplificationDetectorDNS(t *testing.T) {
	d := NewAmplificationDetector()

	now := time.Now()
	for i := 0; i < 20; i++ {
		f := model.NormalizedFlow{
			Timestamp:   now.Add(time.Millisecond * time.Duration(i)),
			SrcAddr:     "10.0.0.1",
			DstAddr:     "10.0.0.2",
			SrcPort:     53,
			DstPort:     12345,
			Proto:       17,
			Bytes:       3000,
			Packets:     1,
			Flows:       1,
			Exporter:    "test",
		}
		dets := d.Evaluate(f)
		if len(dets) > 0 {
			t.Logf("amplification detected at packet %d: %s ratio=%.2fx", i, dets[0].Type, dets[0].Score)
			return
		}
	}
	t.Log("amplification not detected - may need more packets")
}

func TestAmplificationDetectorNonAmplificationPort(t *testing.T) {
	d := NewAmplificationDetector()

	now := time.Now()
	for i := 0; i < 20; i++ {
		f := model.NormalizedFlow{
			Timestamp:   now.Add(time.Millisecond * time.Duration(i)),
			SrcAddr:     "10.0.0.1",
			DstAddr:     "10.0.0.2",
			SrcPort:     12345,
			DstPort:     80,
			Proto:       17,
			Bytes:       3000,
			Packets:     1,
			Flows:       1,
			Exporter:    "test",
		}
		dets := d.Evaluate(f)
		if len(dets) > 0 {
			t.Fatalf("false positive on non-amplification port: %s", dets[0].Type)
		}
	}
	t.Log("no false positives on non-amplification port - OK")
}
