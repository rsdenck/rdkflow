package detection

import (
	"math"
	"sync"
	"time"

	"rdkflow/internal/model"
)

type AmplificationDetector struct {
	mu                sync.RWMutex
	windows           map[string]*ampWindow
	knownAmplificationPorts map[uint16]string
}

type ampWindow struct {
	smallRequests uint64
	largeResponses uint64
	start         time.Time
}

func NewAmplificationDetector() *AmplificationDetector {
	ports := map[uint16]string{
		53:   "DNS",
		123:  "NTP",
		1900: "SSDP",
		389:  "CLDAP",
		11211: "Memcached",
		19:   "Chargen",
	}
	return &AmplificationDetector{
		windows:                map[string]*ampWindow{},
		knownAmplificationPorts: ports,
	}
}

func (d *AmplificationDetector) Evaluate(f model.NormalizedFlow) []Detection {
	d.mu.Lock()
	defer d.mu.Unlock()

	var dets []Detection

	_, isAmp := d.knownAmplificationPorts[f.DstPort]
	if !isAmp {
		return dets
	}

	key := f.SrcAddr + ":" + f.DstAddr + ":" + itoa(int(f.DstPort))
	wc, ok := d.windows[key]
	if !ok || time.Since(wc.start) > 10*time.Second {
		wc = &ampWindow{start: time.Now()}
		d.windows[key] = wc
	}

	if f.Packets > 0 && f.Bytes > 512 {
		wc.largeResponses += f.Bytes
		wc.smallRequests++
	} else {
		wc.smallRequests++
	}

	elapsed := time.Since(wc.start).Seconds()
	if elapsed <= 0 {
		elapsed = 1
	}

	ratio := float64(0)
	if wc.smallRequests > 0 {
		ratio = float64(wc.largeResponses) / float64(wc.smallRequests)
	}

	if ratio > 10 && wc.largeResponses > 1024 {
		dets = append(dets, newDetection(
			"amplification", "amplification", "high", 0.80, math.Min(ratio/100, 10),
			f.DstAddr, f.DstPort, f.SrcAddr, f.SrcASN, f.DstASN, f.DstPrefix,
			wc.smallRequests, wc.largeResponses, float64(wc.smallRequests)/elapsed, float64(wc.largeResponses)/elapsed, 1, f.Proto, f.Exporter,
			itoa(int(f.InputIf)), itoa(int(f.OutputIf)),
			"Traffic amplification ("+portName(f.DstPort)+"): "+ratioStr(ratio)+"x ratio",
			"port="+itoa(int(f.DstPort))+" service="+portName(f.DstPort)+" ratio="+ratioStr(ratio),
		))
	}

	return dets
}

func (d *AmplificationDetector) SetAmplificationPort(port uint16, service string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.knownAmplificationPorts[port] = service
}

func portName(port uint16) string {
	ports := map[uint16]string{
		53: "DNS", 123: "NTP", 1900: "SSDP", 389: "CLDAP",
		11211: "Memcached", 19: "Chargen",
	}
	if s, ok := ports[port]; ok {
		return s
	}
	return "unknown"
}
