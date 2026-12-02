package engine

import (
	"testing"
	"time"

	"rdkflow/internal/model"
)

func TestEngineStartStop(t *testing.T) {
	eng := New()
	if eng.IsRunning() {
		t.Fatal("engine should not be running initially")
	}
	eng.Start()
	if !eng.IsRunning() {
		t.Fatal("engine should be running after Start()")
	}
	eng.Stop()
	if eng.IsRunning() {
		t.Fatal("engine should not be running after Stop()")
	}
}

func TestEngineEvaluateFlow(t *testing.T) {
	eng := New()
	eng.Start()
	defer eng.Stop()

	f := model.NormalizedFlow{
		Timestamp: time.Now().UTC(),
		SrcAddr:   "10.0.0.1",
		DstAddr:   "10.0.0.2",
		SrcPort:   12345,
		DstPort:   80,
		Proto:     17, // UDP
		Bytes:     1500,
		Packets:   1,
		Flows:     1,
		Exporter:  "test-exporter",
	}

	dets := eng.EvaluateFlow(f)
	if len(dets) == 0 {
		t.Log("no detections for single flow - expected for low volume")
	} else {
		t.Logf("detected %d flows", len(dets))
		for _, d := range dets {
			t.Logf("  detection: %s %s pps=%.2f bps=%.2f", d.Type, d.Severity, d.Pps, d.Bps)
		}
	}
}

func TestEngineStats(t *testing.T) {
	eng := New()
	stats := eng.Stats()
	if stats["running"] != false {
		t.Fatal("engine should not be running initially")
	}
	eng.Start()
	stats = eng.Stats()
	if stats["running"] != true {
		t.Fatal("engine should be running after Start()")
	}
	eng.Stop()
}

func TestDetectionsEmpty(t *testing.T) {
	eng := New()
	dets := eng.Detections()
	if len(dets) != 0 {
		t.Fatal("should have no detections initially")
	}
}

func TestIncidentsEmpty(t *testing.T) {
	eng := New()
	incs := eng.Incidents()
	if len(incs) != 0 {
		t.Fatal("should have no incidents initially")
	}
}
