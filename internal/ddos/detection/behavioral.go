package detection

import (
	"math"
	"sync"
	"time"

	"rdkflow/internal/model"
)

type BehavioralDetector struct {
	mu        sync.RWMutex
	baselines map[string]*baselineEntry
	ewma      *EWMA
}

type baselineEntry struct {
	ewma      float64
	variance  float64
	count     uint64
	lastSeen  time.Time
	learning  bool
}

func NewBehavioralDetector() *BehavioralDetector {
	return &BehavioralDetector{
		baselines: map[string]*baselineEntry{},
		ewma:      NewEWMA(0.1),
	}
}

func (d *BehavioralDetector) Evaluate(f model.NormalizedFlow) []Detection {
	d.mu.Lock()
	defer d.mu.Unlock()

	var dets []Detection

	key := f.SrcAddr
	entry, ok := d.baselines[key]
	if !ok {
		entry = &baselineEntry{ewma: float64(f.Bytes), learning: true}
		d.baselines[key] = entry
	}

	alpha := 0.1
	entry.ewma = alpha*float64(f.Bytes) + (1-alpha)*entry.ewma
	entry.variance = alpha*math.Pow(float64(f.Bytes)-entry.ewma, 2) + (1-alpha)*entry.variance
	entry.count++
	entry.lastSeen = time.Now()
	entry.learning = entry.count < 100

	stdDev := math.Sqrt(entry.variance / float64(entry.count))
	zScore := 0.0
	if stdDev > 0 {
		zScore = (float64(f.Bytes) - entry.ewma) / stdDev
	}

	if !entry.learning && zScore > 3.0 {
		confidence := math.Min(zScore/10.0, 1.0)
		dets = append(dets, newDetection(
			"traffic_anomaly", "behavioral", "medium", confidence, math.Min(zScore, 10),
			f.DstAddr, f.DstPort, f.SrcAddr, f.SrcASN, f.DstASN, f.DstPrefix,
			f.Packets, f.Bytes, 0, 0, 1, f.Proto, f.Exporter,
			itoa(int(f.InputIf)), itoa(int(f.OutputIf)),
			"Behavioral anomaly from "+f.SrcAddr+": z-score="+ratioStr(zScore),
			"ewma="+ratioStr(entry.ewma)+" z_score="+ratioStr(zScore)+" bytes="+itoa(int(f.Bytes)),
		))
	}

	return dets
}

func (d *BehavioralDetector) GetBaseline(src string) (float64, float64, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	entry, ok := d.baselines[src]
	if !ok {
		return 0, 0, false
	}
	return entry.ewma, math.Sqrt(entry.variance / float64(entry.count)), true
}
