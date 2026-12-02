package detection

import (
	"math"
	"sync"
	"time"

	"rdkflow/internal/model"
)

type ICMPFloodDetector struct {
	mu        sync.RWMutex
	windows   map[string]*windowCounter
	threshold float64
}

func NewICMPFloodDetector() *ICMPFloodDetector {
	return &ICMPFloodDetector{
		windows:   map[string]*windowCounter{},
		threshold: 2000,
	}
}

func (d *ICMPFloodDetector) Evaluate(f model.NormalizedFlow) []Detection {
	if f.Proto != 1 {
		return nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	key := f.SrcAddr + ":" + f.DstAddr
	wc, ok := d.windows[key]
	if !ok || time.Since(wc.start) > 10*time.Second {
		wc = &windowCounter{start: time.Now()}
		d.windows[key] = wc
	}
	wc.packets += f.Packets
	wc.bytes += f.Bytes

	elapsed := time.Since(wc.start).Seconds()
	if elapsed <= 0 {
		elapsed = 1
	}
	pps := ppsCalc(wc.packets, elapsed)

	if pps > d.threshold {
		dets := []Detection{
			newDetection(
				"icmp_flood", "protocol", "medium", 0.75, math.Min(pps/500, 10),
				f.DstAddr, f.DstPort, f.SrcAddr, f.SrcASN, f.DstASN, f.DstPrefix,
				wc.packets, wc.bytes, pps, bpsCalc(wc.bytes, elapsed), 1, f.Proto, f.Exporter,
				itoa(int(f.InputIf)), itoa(int(f.OutputIf)),
				"ICMP flood: "+ppsStr(pps)+" pps to "+f.DstAddr,
				"pps="+ppsStr(pps)+" threshold="+ppsStr(d.threshold),
			),
		}
		return dets
	}
	return nil
}

func (d *ICMPFloodDetector) SetThreshold(v float64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.threshold = v
}
