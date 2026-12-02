package store

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"rdkflow/internal/model"
)

type Store struct {
	mu       sync.RWMutex
	flows    []model.Flow
	snmp     []model.SNMPMetric
	alerts   []model.Alert
	probes   []model.ProbeResult
	maxFlow  int
	maxSNMP  int
	maxAlert int
	maxProbe int
}

func New() *Store { return &Store{maxFlow: 10000, maxSNMP: 5000, maxAlert: 2000, maxProbe: 2000} }

func (s *Store) AddFlow(f model.Flow) {
	s.mu.Lock(); defer s.mu.Unlock()
	s.flows = append(s.flows, f)
	if len(s.flows) > s.maxFlow { s.flows = s.flows[len(s.flows)-s.maxFlow:] }
}
func (s *Store) AddSNMP(m model.SNMPMetric) {
	s.mu.Lock(); defer s.mu.Unlock()
	s.snmp = append(s.snmp, m)
	if len(s.snmp) > s.maxSNMP { s.snmp = s.snmp[len(s.snmp)-s.maxSNMP:] }
}
func (s *Store) AddAlert(a model.Alert) {
	s.mu.Lock(); defer s.mu.Unlock()
	s.alerts = append(s.alerts, a)
	if len(s.alerts) > s.maxAlert { s.alerts = s.alerts[len(s.alerts)-s.maxAlert:] }
}
func (s *Store) AddProbeResult(p model.ProbeResult) {
	s.mu.Lock(); defer s.mu.Unlock()
	s.probes = append(s.probes, p)
	if len(s.probes) > s.maxProbe { s.probes = s.probes[len(s.probes)-s.maxProbe:] }
}
func revF(in []model.Flow) []model.Flow { out:=make([]model.Flow,len(in)); copy(out,in); for i,j:=0,len(out)-1;i<j;i,j=i+1,j-1{out[i],out[j]=out[j],out[i]}; return out }
func revS(in []model.SNMPMetric) []model.SNMPMetric { out:=make([]model.SNMPMetric,len(in)); copy(out,in); for i,j:=0,len(out)-1;i<j;i,j=i+1,j-1{out[i],out[j]=out[j],out[i]}; return out }
func revA(in []model.Alert) []model.Alert { out:=make([]model.Alert,len(in)); copy(out,in); for i,j:=0,len(out)-1;i<j;i,j=i+1,j-1{out[i],out[j]=out[j],out[i]}; return out }
func revP(in []model.ProbeResult) []model.ProbeResult { out:=make([]model.ProbeResult,len(in)); copy(out,in); for i,j:=0,len(out)-1;i<j;i,j=i+1,j-1{out[i],out[j]=out[j],out[i]}; return out }
func (s *Store) Flows(limit, offset int) []model.Flow {
	s.mu.RLock(); defer s.mu.RUnlock()
	n := len(s.flows)
	if offset < 0 { offset = 0 }
	if offset > n { offset = n }
	end := n - offset
	start := end - limit
	if limit <= 0 || start < 0 { start = 0 }
	if end <= start { return nil }
	return revF(s.flows[start:end])
}
func (s *Store) FlowsCount() int { s.mu.RLock(); defer s.mu.RUnlock(); return len(s.flows) }

func (s *Store) FlowsByTime(minutes, limit, offset int) []model.Flow {
	s.mu.RLock(); defer s.mu.RUnlock()
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(minutes) * time.Minute)
	var filtered []model.Flow
	for _, f := range s.flows {
		if f.Timestamp.Before(cutoff) { continue }
		filtered = append(filtered, f)
	}
	// reverse for newest first
	var rev []model.Flow
	for i := len(filtered) - 1; i >= 0; i-- { rev = append(rev, filtered[i]) }
	// apply offset and limit
	if offset < 0 { offset = 0 }
	if offset > len(rev) { offset = len(rev) }
	rev = rev[offset:]
	if limit > 0 && len(rev) > limit { rev = rev[:limit] }
	return rev
}
func (s *Store) SNMP(limit int) []model.SNMPMetric { s.mu.RLock(); defer s.mu.RUnlock(); if limit<=0||limit>len(s.snmp){limit=len(s.snmp)}; return revS(s.snmp[len(s.snmp)-limit:]) }
func (s *Store) Alerts(limit int) []model.Alert { s.mu.RLock(); defer s.mu.RUnlock(); if limit<=0||limit>len(s.alerts){limit=len(s.alerts)}; return revA(s.alerts[len(s.alerts)-limit:]) }
func (s *Store) AlertsByTime(minutes, limit int) []model.Alert {
	s.mu.RLock(); defer s.mu.RUnlock()
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(minutes) * time.Minute)
	var filtered []model.Alert
	for _, a := range s.alerts {
		if a.Timestamp.Before(cutoff) { continue }
		filtered = append(filtered, a)
	}
	var rev []model.Alert
	for i := len(filtered) - 1; i >= 0; i-- { rev = append(rev, filtered[i]) }
	if limit > 0 && len(rev) > limit { rev = rev[:limit] }
	return rev
}
func (s *Store) ResolveAlert(id string) bool { s.mu.Lock(); defer s.mu.Unlock(); for i := range s.alerts { if s.alerts[i].ID == id { s.alerts[i].Resolved = true; return true } }; return false }
func (s *Store) Probes(limit int) []model.ProbeResult { s.mu.RLock(); defer s.mu.RUnlock(); if limit<=0||limit>len(s.probes){limit=len(s.probes)}; return revP(s.probes[len(s.probes)-limit:]) }
func (s *Store) SNMPByTime(minutes, limit int) []model.SNMPMetric {
	s.mu.RLock(); defer s.mu.RUnlock()
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(minutes) * time.Minute)
	var filtered []model.SNMPMetric
	for _, m := range s.snmp {
		if m.Timestamp.Before(cutoff) { continue }
		filtered = append(filtered, m)
	}
	var rev []model.SNMPMetric
	for i := len(filtered) - 1; i >= 0; i-- { rev = append(rev, filtered[i]) }
	if limit > 0 && len(rev) > limit { rev = rev[:limit] }
	return rev
}

func (s *Store) ProbesByTime(minutes, limit int) []model.ProbeResult {
	s.mu.RLock(); defer s.mu.RUnlock()
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(minutes) * time.Minute)
	var filtered []model.ProbeResult
	for _, p := range s.probes {
		if p.Timestamp.Before(cutoff) { continue }
		filtered = append(filtered, p)
	}
	var rev []model.ProbeResult
	for i := len(filtered) - 1; i >= 0; i-- { rev = append(rev, filtered[i]) }
	if limit > 0 && len(rev) > limit { rev = rev[:limit] }
	return rev
}

type Agg struct { Key string `json:"key"`; Bytes uint64 `json:"bytes"`; Packets uint64 `json:"packets"`; Flows uint64 `json:"flows"` }

func topN(m map[string]*Agg, n int) []Agg {
	out := make([]Agg,0,len(m))
	for _,v := range m { out = append(out, *v) }
	sort.Slice(out, func(i,j int) bool { if out[i].Bytes==out[j].Bytes { return out[i].Flows>out[j].Flows }; return out[i].Bytes>out[j].Bytes })
	if n>0 && len(out)>n { out=out[:n] }
	return out
}

func (s *Store) Aggregate(n int) map[string]any {
	s.mu.RLock(); defer s.mu.RUnlock()
	src, dst, proto, sport, dport := map[string]*Agg{}, map[string]*Agg{}, map[string]*Agg{}, map[string]*Agg{}, map[string]*Agg{}
	var totalB, totalP uint64
	for _,f := range s.flows {
		totalB += f.Bytes; totalP += f.Packets
		add := func(m map[string]*Agg,k string){ if k==""{k="unknown"}; if _,ok:=m[k]; !ok { m[k]=&Agg{Key:k} }; m[k].Bytes+=f.Bytes; m[k].Packets+=f.Packets; m[k].Flows++ }
		add(src,f.SrcAddr); add(dst,f.DstAddr)
		pname := map[uint8]string{1:"icmp",6:"tcp",17:"udp"}[f.Proto]; if pname=="" { pname="other" }; add(proto,pname)
		add(sport,itoa(int(f.SrcPort))); add(dport,itoa(int(f.DstPort)))
	}
	return map[string]any{"total_bytes":totalB,"total_packets":totalP,"top_src":topN(src,n),"top_dst":topN(dst,n),"top_proto":topN(proto,n),"top_src_ports":topN(sport,n),"top_dst_ports":topN(dport,n)}
}

func itoa(i int) string { if i==0 { return "0" }; b:=[]byte{}; for i>0 { b=append([]byte{byte('0'+i%10)}, b...); i/=10 }; return string(b) }

func (s *Store) Stats() map[string]any { s.mu.RLock(); defer s.mu.RUnlock(); a:=s.Aggregate(0); return map[string]any{"flows":len(s.flows),"snmp":len(s.snmp),"alerts":len(s.alerts),"total_bytes":a["total_bytes"],"total_packets":a["total_packets"]} }

// TimeSeries returns bytes/packets per minute for the last N minutes.
func (s *Store) TimeSeries(minutes int) map[string]any {
	s.mu.RLock(); defer s.mu.RUnlock()
	now := time.Now().UTC()
	buckets := map[string]*tsBucket{}
	var order []string
	for i := minutes - 1; i >= 0; i-- {
		t := now.Add(-time.Duration(i) * time.Minute).Truncate(time.Minute)
		key := t.Format("15:04")
		buckets[key] = &tsBucket{ts: key, Bytes: 0, Packets: 0}
		order = append(order, key)
	}
	cutoff := now.Add(-time.Duration(minutes) * time.Minute)
	for _, f := range s.flows {
		if f.Timestamp.Before(cutoff) {
			continue
		}
		key := f.Timestamp.UTC().Truncate(time.Minute).Format("15:04")
		b, ok := buckets[key]
		if !ok {
			b = &tsBucket{ts: key, Bytes: 0, Packets: 0}
			buckets[key] = b
			order = append(order, key)
		}
		b.Bytes += f.Bytes
		b.Packets += f.Packets
	}
	out := make([]tsBucket, 0, len(order))
	for _, k := range order {
		if b, ok := buckets[k]; ok {
			out = append(out, *b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ts < out[j].ts })
	return map[string]any{"points": out, "window_minutes": minutes}
}

type tsBucket struct {
	ts      string `json:"ts"`
	Bytes   uint64 `json:"bytes"`
	Packets uint64 `json:"packets"`
}

// TopTalkers returns top N sources/destinations over the last N minutes.
func (s *Store) TopTalkers(n, minutes int) map[string]any {
	s.mu.RLock(); defer s.mu.RUnlock()
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(minutes) * time.Minute)
	src, dst := map[string]*Agg{}, map[string]*Agg{}
	var totalB uint64
	for _, f := range s.flows {
		if f.Timestamp.Before(cutoff) {
			continue
		}
		totalB += f.Bytes
		add := func(m map[string]*Agg, k string) {
			if k == "" { k = "unknown" }
			if _, ok := m[k]; !ok { m[k] = &Agg{Key: k} }
			m[k].Bytes += f.Bytes; m[k].Packets += f.Packets; m[k].Flows++
		}
		add(src, f.SrcAddr)
		add(dst, f.DstAddr)
	}
	return map[string]any{"window_minutes": minutes, "total_bytes": totalB, "top_src": topN(src, n), "top_dst": topN(dst, n)}
}

// Explore filters flows by key=value query (comma separated), groups by field, paginates.
func (s *Store) Explore(q, groupBy string, limit, offset, minutes int) map[string]any {
	s.mu.RLock(); defer s.mu.RUnlock()
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(minutes) * time.Minute)
	filters := map[string]string{}
	for _, part := range strings.Split(q, ",") {
		part = strings.TrimSpace(part)
		if part == "" { continue }
		kv := strings.SplitN(part, "=", 2)
		if len(kv) == 2 { filters[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1]) }
	}
	type bucket struct{ Key string; Bytes uint64; Packets uint64; Flows uint64 }
	buckets := map[string]*bucket{}
	var total uint64
	var rows []model.Flow
	for _, f := range s.flows {
		if f.Timestamp.Before(cutoff) { continue }
		match := true
		for k, v := range filters {
			var fv string
			switch k {
			case "src_addr": fv = f.SrcAddr
			case "dst_addr": fv = f.DstAddr
			case "exporter": fv = f.Exporter
			case "protocol": fv = f.Protocol
			case "proto": fv = strconvIfaceFlow(f.Proto)
			}
			if fv != v { match = false; break }
		}
		if !match { continue }
		total++
		var g string
		switch groupBy {
		case "src_addr": g = f.SrcAddr
		case "dst_addr": g = f.DstAddr
		case "exporter": g = f.Exporter
		case "proto": g = strconvIfaceFlow(f.Proto)
		case "protocol": g = f.Protocol
		default: g = f.SrcAddr
		}
		if g == "" { g = "unknown" }
		b, ok := buckets[g]
		if !ok { b = &bucket{Key: g}; buckets[g] = b }
		b.Bytes += f.Bytes; b.Packets += f.Packets; b.Flows++
		rows = append(rows, f)
	}
	out := make([]map[string]any, 0, len(buckets))
	for _, b := range buckets {
		out = append(out, map[string]any{
			"Key": b.Key, "Bytes": b.Bytes, "Packets": b.Packets, "Flows": b.Flows,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["Bytes"].(uint64) > out[j]["Bytes"].(uint64) })
	if offset > 0 && len(out) > offset { out = out[offset:] }
	if limit > 0 && len(out) > limit { out = out[:limit] }
	if offset > 0 && len(rows) > offset { rows = rows[offset:] }
	if limit > 0 && len(rows) > limit { rows = rows[:limit] }
	return map[string]any{"window_minutes": minutes, "total": total, "groups": out, "rows": rows, "offset": offset, "limit": limit}
}

func strconvIfaceFlow(p uint8) string { return strconv.Itoa(int(p)) }

func minInt(a, b int) int { if a < b { return a }; return b }

// Conversations returns top N source:destination conversations over the last N minutes.
func (s *Store) Conversations(n, minutes int) map[string]any {
	s.mu.RLock(); defer s.mu.RUnlock()
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(minutes) * time.Minute)
	type conv struct{ Key string; Bytes uint64; Packets uint64; Flows uint64 }
	m := map[string]*conv{}
	var total uint64
	for _, f := range s.flows {
		if f.Timestamp.Before(cutoff) { continue }
		total++
		key := f.SrcAddr + ":" + itoaU16(f.SrcPort) + " -> " + f.DstAddr + ":" + itoaU16(f.DstPort)
		c, ok := m[key]
		if !ok { c = &conv{Key: key}; m[key] = c }
		c.Bytes += f.Bytes; c.Packets += f.Packets; c.Flows++
	}
	out := make([]conv, 0, len(m))
	for _, c := range m { out = append(out, *c) }
	sort.Slice(out, func(i, j int) bool { return out[i].Bytes > out[j].Bytes })
	if n > 0 && len(out) > n { out = out[:n] }
	return map[string]any{"window_minutes": minutes, "total": total, "conversations": out}
}

// TopApplications returns top N destination ports (applications) over the last N minutes.
func (s *Store) TopApplications(n, minutes int) map[string]any {
	s.mu.RLock(); defer s.mu.RUnlock()
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(minutes) * time.Minute)
	apps := map[string]*Agg{}
	for _, f := range s.flows {
		if f.Timestamp.Before(cutoff) { continue }
		app := portAppName(f.DstPort)
		c, ok := apps[app]
		if !ok { c = &Agg{Key: app}; apps[app] = c }
		c.Bytes += f.Bytes; c.Packets += f.Packets; c.Flows++
	}
	out := topN(apps, n)
	return map[string]any{"window_minutes": minutes, "applications": out}
}

func portAppName(port uint16) string {
	switch port {
	case 20, 21: return "FTP"
	case 22: return "SSH"
	case 25: return "SMTP"
	case 53: return "DNS"
	case 80: return "HTTP"
	case 110: return "POP3"
	case 143: return "IMAP"
	case 443: return "HTTPS"
	case 465: return "SMTPS"
	case 587: return "SMTP Submission"
	case 993: return "IMAPS"
	case 995: return "POP3S"
	case 3306: return "MySQL"
	case 3389: return "RDP"
	case 5432: return "PostgreSQL"
	case 8080: return "HTTP-Proxy"
	case 8443: return "HTTPS-Alt"
	case 2202: return "SSH-Alt"
	default: return itoaU16(port)
	}
}

func itoaU16(v uint16) string {
	if v == 0 { return "0" }
	var b []byte
	for v > 0 { b = append([]byte{byte('0' + v%10)}, b...); v /= 10 }
	return string(b)
}
