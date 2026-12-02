package store

import (
	"sort"
	"sync"
	"rdkflow/internal/model"
)

type Store struct {
	mu       sync.RWMutex
	flows    []model.Flow
	snmp     []model.SNMPMetric
	alerts   []model.Alert
	maxFlow  int
	maxSNMP  int
	maxAlert int
}

func New() *Store { return &Store{maxFlow: 10000, maxSNMP: 5000, maxAlert: 2000} }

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
func revF(in []model.Flow) []model.Flow { out:=make([]model.Flow,len(in)); copy(out,in); for i,j:=0,len(out)-1;i<j;i,j=i+1,j-1{out[i],out[j]=out[j],out[i]}; return out }
func revS(in []model.SNMPMetric) []model.SNMPMetric { out:=make([]model.SNMPMetric,len(in)); copy(out,in); for i,j:=0,len(out)-1;i<j;i,j=i+1,j-1{out[i],out[j]=out[j],out[i]}; return out }
func revA(in []model.Alert) []model.Alert { out:=make([]model.Alert,len(in)); copy(out,in); for i,j:=0,len(out)-1;i<j;i,j=i+1,j-1{out[i],out[j]=out[j],out[i]}; return out }
func (s *Store) Flows(limit int) []model.Flow { s.mu.RLock(); defer s.mu.RUnlock(); if limit<=0||limit>len(s.flows){limit=len(s.flows)}; return revF(s.flows[len(s.flows)-limit:]) }
func (s *Store) SNMP(limit int) []model.SNMPMetric { s.mu.RLock(); defer s.mu.RUnlock(); if limit<=0||limit>len(s.snmp){limit=len(s.snmp)}; return revS(s.snmp[len(s.snmp)-limit:]) }
func (s *Store) Alerts(limit int) []model.Alert { s.mu.RLock(); defer s.mu.RUnlock(); if limit<=0||limit>len(s.alerts){limit=len(s.alerts)}; return revA(s.alerts[len(s.alerts)-limit:]) }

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
