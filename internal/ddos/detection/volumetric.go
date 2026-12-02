package detection

import (
	"math"
	"sync"
	"time"

	"rdkflow/internal/model"
)

type VolumetricDetector struct {
	mu        sync.RWMutex
	windows   map[string]*windowCounter
	thresholds map[string]float64
}

func NewVolumetricDetector() *VolumetricDetector {
	return &VolumetricDetector{
		windows:    map[string]*windowCounter{},
		thresholds: map[string]float64{
			"udp_flood_pps": 5000,
			"tcp_flood_pps": 5000,
			"icmp_flood_pps": 2000,
			"generic_pps":   10000,
		},
	}
}

func (d *VolumetricDetector) Evaluate(f model.NormalizedFlow) []Detection {
	d.mu.Lock()
	defer d.mu.Unlock()

	var dets []Detection
	key := f.SrcAddr + ":" + f.DstAddr + ":" + itoa(int(f.DstPort))

	wc, ok := d.windows[key]
	if !ok || time.Since(wc.start) > 10*time.Second {
		wc = &windowCounter{start: time.Now()}
		d.windows[key] = wc
	}
	wc.packets += f.Packets
	wc.bytes += f.Bytes
	wc.flows += f.Flows

	elapsed := time.Since(wc.start).Seconds()
	if elapsed <= 0 {
		elapsed = 1
	}
	pps := ppsCalc(wc.packets, elapsed)
	bps := bpsCalc(wc.bytes, elapsed)

	if f.Proto == 17 && pps > d.thresholds["udp_flood_pps"] {
		dets = append(dets, newDetection(
			"udp_flood", "volumetric", "critical", 0.85, math.Min(pps/1000, 10),
			f.DstAddr, f.DstPort, f.SrcAddr, f.SrcASN, f.DstASN, f.DstPrefix,
			wc.packets, wc.bytes, pps, bps, wc.flows, f.Proto, f.Exporter,
			itoa(int(f.InputIf)), itoa(int(f.OutputIf)),
			"UDP flood: "+ppsStr(pps)+" pps to "+f.DstAddr,
			"pps="+ppsStr(pps)+" threshold="+ppsStr(d.thresholds["udp_flood_pps"]),
		))
	}

	if f.Proto == 6 && pps > d.thresholds["tcp_flood_pps"] {
		dets = append(dets, newDetection(
			"tcp_flood", "volumetric", "high", 0.80, math.Min(pps/1000, 10),
			f.DstAddr, f.DstPort, f.SrcAddr, f.SrcASN, f.DstASN, f.DstPrefix,
			wc.packets, wc.bytes, pps, bps, wc.flows, f.Proto, f.Exporter,
			itoa(int(f.InputIf)), itoa(int(f.OutputIf)),
			"TCP flood: "+ppsStr(pps)+" pps to "+f.DstAddr,
			"pps="+ppsStr(pps)+" threshold="+ppsStr(d.thresholds["tcp_flood_pps"]),
		))
	}

	if f.Proto == 1 && pps > d.thresholds["icmp_flood_pps"] {
		dets = append(dets, newDetection(
			"icmp_flood", "volumetric", "medium", 0.75, math.Min(pps/500, 10),
			f.DstAddr, f.DstPort, f.SrcAddr, f.SrcASN, f.DstASN, f.DstPrefix,
			wc.packets, wc.bytes, pps, bps, wc.flows, f.Proto, f.Exporter,
			itoa(int(f.InputIf)), itoa(int(f.OutputIf)),
			"ICMP flood: "+ppsStr(pps)+" pps to "+f.DstAddr,
			"pps="+ppsStr(pps)+" threshold="+ppsStr(d.thresholds["icmp_flood_pps"]),
		))
	}

	if pps > d.thresholds["generic_pps"] {
		dets = append(dets, newDetection(
			"generic_volumetric", "volumetric", "high", 0.70, math.Min(pps/2000, 10),
			f.DstAddr, f.DstPort, f.SrcAddr, f.SrcASN, f.DstASN, f.DstPrefix,
			wc.packets, wc.bytes, pps, bps, wc.flows, f.Proto, f.Exporter,
			itoa(int(f.InputIf)), itoa(int(f.OutputIf)),
			"Generic volumetric attack: "+ppsStr(pps)+" pps",
			"pps="+ppsStr(pps)+" threshold="+ppsStr(d.thresholds["generic_pps"]),
		))
	}

	return dets
}

func (d *VolumetricDetector) SetThreshold(name string, value float64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.thresholds[name] = value
}
