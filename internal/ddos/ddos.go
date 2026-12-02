package ddos

import (
	"log"
	"sync"
	"time"
)

type Detection struct {
	Type             string    `json:"type"`
	Target           string    `json:"target"`
	Port             uint16    `json:"port"`
	Severity         string    `json:"severity"`
	Start            time.Time `json:"start"`
	Packets          uint64    `json:"packets"`
	Bytes            uint64    `json:"bytes"`
	Pps              float64   `json:"pps"`
	Bps              float64   `json:"bps"`
	Message          string    `json:"message"`
}

type Engine struct {
	mu        sync.Mutex
	detections []Detection
	max       int
	counts    map[string]windowCounter
}

type windowCounter struct {
	packets uint64
	bytes   uint64
	start   time.Time
}

func New() *Engine {
	return &Engine{max: 1000, counts: map[string]windowCounter{}}
}

func (e *Engine) Evaluate(src, dst string, port uint16, proto uint8, packets, bytes uint64, now time.Time) []Detection {
	e.mu.Lock(); defer e.mu.Unlock()
	var alerts []Detection
	key := src + ":" + dst + ":" + itoa(int(port))
	wc, ok := e.counts[key]
	if !ok || now.Sub(wc.start) > 10*time.Second {
		wc = windowCounter{start: now}
	}
	wc.packets += packets
	wc.bytes += bytes
	e.counts[key] = wc

	elapsed := now.Sub(wc.start).Seconds()
	if elapsed <= 0 { elapsed = 1 }
	pps := float64(wc.packets) / elapsed
	bps := float64(wc.bytes) / elapsed

	if proto == 17 && pps > 5000 { // UDP
		alerts = append(alerts, Detection{Type: "udp_flood", Target: dst, Port: port, Severity: "critical",
			Start: now, Packets: wc.packets, Bytes: wc.bytes, Pps: pps, Bps: bps,
			Message: "UDP flood detected from " + src + " to " + dst + ":" + itoa(int(port))})
	}
	if proto == 6 && pps > 5000 { // TCP
		alerts = append(alerts, Detection{Type: "tcp_flood", Target: dst, Port: port, Severity: "high",
			Start: now, Packets: wc.packets, Bytes: wc.bytes, Pps: pps, Bps: bps,
			Message: "TCP flood detected from " + src + " to " + dst + ":" + itoa(int(port))})
	}
	if proto == 1 && pps > 2000 { // ICMP
		alerts = append(alerts, Detection{Type: "icmp_flood", Target: dst, Port: port, Severity: "medium",
			Start: now, Packets: wc.packets, Bytes: wc.bytes, Pps: pps, Bps: bps,
			Message: "ICMP flood detected from " + src + " to " + dst})
	}

	if packets > 0 && float64(bytes)/float64(packets) > 512 {
		alerts = append(alerts, Detection{Type: "amplification", Target: dst, Port: port, Severity: "high",
			Start: now, Packets: wc.packets, Bytes: wc.bytes, Pps: pps, Bps: bps,
			Message: "Traffic amplification detected from " + src + " (avg " + itoa(int(bytes/packets)) + " bytes/pkt)"})
	}

	if len(alerts) > 0 {
		e.detections = append(e.detections, alerts...)
		if len(e.detections) > e.max {
			e.detections = e.detections[len(e.detections)-e.max:]
		}
		log.Printf("DDOS: %s %s", alerts[0].Type, alerts[0].Message)
	}
	return alerts
}

func (e *Engine) List() []Detection {
	e.mu.Lock(); defer e.mu.Unlock()
	out := make([]Detection, len(e.detections))
	copy(out, e.detections)
	return out
}

func itoa(i int) string {
	if i == 0 { return "0" }
	var b []byte
	for i > 0 { b = append([]byte{byte('0' + i%10)}, b...); i /= 10 }
	return string(b)
}
