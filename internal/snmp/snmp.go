package snmp

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"
)

const (
	Counter32Max = uint64(1<<32 - 1)
	Counter64Max = uint64(1<<64 - 1)
)

type Sample struct {
	Timestamp time.Time
	OID       string
	Name      string
	Value     float64
	IsRate64  bool
}

type Engine struct {
	mu      sync.Mutex
	prev    map[string]sample
	ifSpeed map[string]float64
}

type sample struct {
	ts   time.Time
	val  uint64
	bits bool
}

func New() *Engine {
	return &Engine{prev: map[string]sample{}, ifSpeed: map[string]float64{}}
}

func (e *Engine) poll(target, community string, oids []oidDef) []Sample {
	g := &gosnmp.GoSNMP{Target: target, Port: 161, Community: community, Version: gosnmp.Version2c, Timeout: 3 * time.Second, Retries: 1}
	if err := g.Connect(); err != nil {
		log.Printf("snmp connect %s: %v", target, err)
		return nil
	}
	defer g.Conn.Close()
	var req []string
	for _, o := range oids {
		req = append(req, o.OID)
	}
	pkt, err := g.Get(req)
	if err != nil {
		log.Printf("snmp get %s: %v", target, err)
		return nil
	}
	now := time.Now().UTC()
	out := []Sample{}
	for i, v := range pkt.Variables {
		name := oids[i].Name
		oid := oids[i].OID
		kind := oids[i].Kind
		val, ok := toUint(v.Value)
		if !ok {
			continue
		}
		key := target + ":" + oid
		e.mu.Lock()
		prev, hav := e.prev[key]
		e.prev[key] = sample{ts: now, val: val, bits: kind == "octets" || kind == "octets64"}
		e.mu.Unlock()
		if hav && now.After(prev.ts) {
			elapsed := now.Sub(prev.ts).Seconds()
			if elapsed > 0 {
				var delta uint64
				max := uint64(Counter32Max)
				if kind == "counter64" || kind == "octets64" {
					max = Counter64Max
				}
				if val >= prev.val {
					delta = val - prev.val
				} else {
					delta = (max - prev.val) + val + 1 // rollover
				}
				rate := float64(delta) / elapsed
				out = append(out, Sample{Timestamp: now, OID: oid, Name: name, Value: rate, IsRate64: kind == "octets64"})
				if kind == "octets" || kind == "octets64" {
					if speed, ok := e.ifSpeed[key]; ok && speed > 0 {
						out[len(out)-1].Value = rate * 8 / speed * 100 // utilization %
					}
				}
			}
		}
	}
	return out
}

func toUint(v any) (uint64, bool) {
	switch n := v.(type) {
	case int:
		return uint64(n), true
	case int32:
		return uint64(n), true
	case int64:
		return uint64(n), true
	case uint:
		return uint64(n), true
	case uint32:
		return uint64(n), true
	case uint64:
		return n, true
	case float64:
		return uint64(n), true
	case []byte:
		var r uint64
		for _, b := range n {
			r = r<<8 | uint64(b)
		}
		return r, true
	case string:
		var r uint64
		for i := 0; i < len(n); i++ {
			r = r<<8 | uint64(n[i])
		}
		return r, true
	default:
		return 0, false
	}
}

type oidDef struct {
	Name string
	OID  string
	Kind string // counter32, counter64, octets, octets64, gauge, string
}

var ErrNotFound = errors.New("oid not found")

func (e *Engine) SetInterfaceSpeed(target, oid string, speed float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ifSpeed[target+":"+oid] = speed
}

func (e *Engine) DiscoveryOIDs() []oidDef {
	return []oidDef{
		{"sysUpTime", ".1.3.6.1.2.1.1.3.0", "counter32"},
		{"ifDescr.1", ".1.3.6.1.2.1.2.2.1.2.1", "string"},
		{"ifInOctets.1", ".1.3.6.1.2.1.2.2.1.10.1", "octets"},
		{"ifOutOctets.1", ".1.3.6.1.2.1.2.2.1.16.1", "octets"},
		{"ifInOctets64.1", ".1.3.6.1.2.1.31.1.1.1.6.1", "octets64"},
		{"ifOutOctets64.1", ".1.3.6.1.2.1.31.1.1.1.10.1", "octets64"},
		{"ifInErrors.1", ".1.3.6.1.2.1.2.2.1.14.1", "counter32"},
		{"ifOutErrors.1", ".1.3.6.1.2.1.2.2.1.20.1", "counter32"},
		{"ifSpeed.1", ".1.3.6.1.2.1.2.2.1.5.1", "gauge"},
		{"ifOperStatus.1", ".1.3.6.1.2.1.2.2.1.8.1", "gauge"},
	}
}

func (e *Engine) PollOnce(target, community string) []Sample {
	return e.poll(target, community, e.DiscoveryOIDs())
}

func init() { _ = fmt.Sprintf }
