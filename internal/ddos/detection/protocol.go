package detection

import (
	"math"
	"sync"
	"time"

	"rdkflow/internal/model"
)

type ProtocolDetector struct {
	mu        sync.RWMutex
	windows   map[string]*synWindow
}

type synWindow struct {
	syn   uint64
	total uint64
	start time.Time
}

func NewProtocolDetector() *ProtocolDetector {
	return &ProtocolDetector{
		windows: map[string]*synWindow{},
	}
}

func (d *ProtocolDetector) Evaluate(f model.NormalizedFlow) []Detection {
	d.mu.Lock()
	defer d.mu.Unlock()

	var dets []Detection
	if f.Proto != 6 {
		return dets
	}

	key := f.SrcAddr + ":" + f.DstAddr + ":" + itoa(int(f.DstPort))
	wc, ok := d.windows[key]
	if !ok || time.Since(wc.start) > 10*time.Second {
		wc = &synWindow{start: time.Now()}
		d.windows[key] = wc
	}
	wc.total++

	tcpFlags := f.TCPFlags
	if tcpFlags&0x02 != 0 {
		wc.syn++
	}

	elapsed := time.Since(wc.start).Seconds()
	if elapsed <= 0 {
		elapsed = 1
	}
	synPps := float64(wc.syn) / elapsed

	if synPps > 2000 && float64(wc.syn)/float64(wc.total) > 0.7 {
		dets := []Detection{
			newDetection(
				"tcp_syn_flood", "protocol", "high", 0.75, math.Min(synPps/1000, 10),
				f.DstAddr, f.DstPort, f.SrcAddr, f.SrcASN, f.DstASN, f.DstPrefix,
				wc.total, 0, synPps, 0, 1, f.Proto, f.Exporter,
				itoa(int(f.InputIf)), itoa(int(f.OutputIf)),
				"TCP SYN flood: "+ppsStr(synPps)+" syn pps ("+itoa(int(wc.syn))+"/"+itoa(int(wc.total))+" total)",
				"syn_pps="+ppsStr(synPps)+" syn_ratio="+ratioStr(float64(wc.syn)/float64(wc.total)),
			),
		}
		return dets
	}

	return nil
}
