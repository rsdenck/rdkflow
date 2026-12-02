package detection

import (
	"math"
	"sync"
	"time"

	"rdkflow/internal/model"
)

type TCPSYNFloodDetector struct {
	mu        sync.RWMutex
	windows   map[string]*synWindow
	threshold float64
	ratio     float64
}

func NewTCPSYNFloodDetector() *TCPSYNFloodDetector {
	return &TCPSYNFloodDetector{
		windows:   map[string]*synWindow{},
		threshold: 2000,
		ratio:     0.7,
	}
}

func (d *TCPSYNFloodDetector) Evaluate(f model.NormalizedFlow) []Detection {
	if f.Proto != 6 {
		return nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	key := f.SrcAddr + ":" + f.DstAddr + ":" + itoa(int(f.DstPort))
	wc, ok := d.windows[key]
	if !ok || time.Since(wc.start) > 10*time.Second {
		wc = &synWindow{start: time.Now()}
		d.windows[key] = wc
	}
	wc.total++

	if f.TCPFlags&0x02 != 0 {
		wc.syn++
	}

	elapsed := time.Since(wc.start).Seconds()
	if elapsed <= 0 {
		elapsed = 1
	}
	synPps := float64(wc.syn) / elapsed

	if synPps > d.threshold && float64(wc.syn)/float64(wc.total) > d.ratio {
		dets := []Detection{
			newDetection(
				"tcp_syn_flood", "protocol", "high", 0.75, math.Min(synPps/1000, 10),
				f.DstAddr, f.DstPort, f.SrcAddr, f.SrcASN, f.DstASN, f.DstPrefix,
				wc.total, 0, synPps, 0, 1, f.Proto, f.Exporter,
				itoa(int(f.InputIf)), itoa(int(f.OutputIf)),
				"TCP SYN flood: "+ppsStr(synPps)+" syn pps",
				"syn_count="+itoa(int(wc.syn))+" total="+itoa(int(wc.total))+" ratio="+ratioStr(float64(wc.syn)/float64(wc.total)),
			),
		}
		return dets
	}
	return nil
}

func (d *TCPSYNFloodDetector) SetThreshold(v float64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.threshold = v
}

func (d *TCPSYNFloodDetector) SetRatio(v float64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ratio = v
}
