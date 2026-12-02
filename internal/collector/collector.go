package collector

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"rdkflow/internal/model"
)

type TemplateField struct {
	Type   uint16
	Length uint16
}

type templateKey struct {
	exporter   string
	sourceID   uint32
	templateID uint16
}

type templateEntry struct {
	fields    []TemplateField
	updatedAt time.Time
}

type ExporterStats struct {
	Exporter      string    `json:"exporter"`
	Packets       uint64    `json:"packets"`
	Flows         uint64    `json:"flows"`
	Errors        uint64    `json:"errors"`
	Templates     int       `json:"templates"`
	LastSeen      time.Time `json:"last_seen"`
	NetFlowV5     uint64    `json:"netflow_v5"`
	NetFlowV9     uint64    `json:"netflow_v9"`
	IPFIX         uint64    `json:"ipfix"`
	SFlow         uint64    `json:"sflow"`
}

type Collector struct {
	mu        sync.RWMutex
	templates map[templateKey]templateEntry
	exporters map[string]*ExporterStats
	templateTTL time.Duration
}

func New() *Collector {
	return &Collector{
		templates:   map[templateKey]templateEntry{},
		exporters:   map[string]*ExporterStats{},
		templateTTL: 10 * time.Minute,
	}
}

func (c *Collector) stats(exporter string) *ExporterStats {
	s, ok := c.exporters[exporter]
	if !ok {
		s = &ExporterStats{Exporter: exporter}
		c.exporters[exporter] = s
	}
	s.LastSeen = time.Now().UTC()
	return s
}

func (c *Collector) ExporterStats() []ExporterStats {
	c.mu.RLock(); defer c.mu.RUnlock()
	out := make([]ExporterStats, 0, len(c.exporters))
	for _, s := range c.exporters {
		cp := *s
		cp.Templates = c.templateCountLocked(s.Exporter)
		out = append(out, cp)
	}
	return out
}

func (c *Collector) templateCountLocked(exporter string) int {
	n := 0
	cutoff := time.Now().Add(-c.templateTTL)
	for k, v := range c.templates {
		if k.exporter == exporter && v.updatedAt.After(cutoff) {
			n++
		}
	}
	return n
}

func (c *Collector) getTemplate(k templateKey) ([]TemplateField, bool) {
	c.mu.RLock(); defer c.mu.RUnlock()
	e, ok := c.templates[k]
	if !ok || time.Now().After(e.updatedAt.Add(c.templateTTL)) {
		return nil, false
	}
	return e.fields, true
}

func (c *Collector) setTemplate(k templateKey, fields []TemplateField) {
	c.mu.Lock(); defer c.mu.Unlock()
	c.templates[k] = templateEntry{fields: fields, updatedAt: time.Now()}
}

func ipStr(b []byte) string {
	if len(b) == 4 || len(b) == 16 {
		return net.IP(b).String()
	}
	return ""
}

func u(b []byte) uint64 {
	switch len(b) {
	case 1:
		return uint64(b[0])
	case 2:
		return uint64(binary.BigEndian.Uint16(b))
	case 4:
		return uint64(binary.BigEndian.Uint32(b))
	case 8:
		return binary.BigEndian.Uint64(b)
	default:
		return 0
	}
}

func newFlow(exporter, protocol string) model.Flow {
	return model.Flow{
		ID:        fmt.Sprintf("%d", time.Now().UnixNano()),
		Timestamp: time.Now().UTC(),
		Exporter:  exporter,
		Protocol:  protocol,
	}
}

// ParseNetFlowV5 parses a NetFlow v5 datagram.
func ParseNetFlowV5(data []byte, exporter string) []model.Flow {
	if len(data) < 24 || binary.BigEndian.Uint16(data[0:2]) != 5 {
		return nil
	}
	count := int(binary.BigEndian.Uint16(data[2:4]))
	if count > 30 {
		count = 30
	}
	var out []model.Flow
	for i := 0; i < count && 24+i*48+48 <= len(data); i++ {
		r := data[24+i*48:]
		f := newFlow(exporter, "netflow-v5")
		f.SrcAddr = net.IP(r[0:4]).String()
		f.DstAddr = net.IP(r[4:8]).String()
		f.NextHop = net.IP(r[8:12]).String()
		f.InputIf = uint32(binary.BigEndian.Uint16(r[12:14]))
		f.OutputIf = uint32(binary.BigEndian.Uint16(r[14:16]))
		f.Packets = uint64(binary.BigEndian.Uint32(r[16:20]))
		f.Bytes = uint64(binary.BigEndian.Uint32(r[20:24]))
		f.SrcPort = binary.BigEndian.Uint16(r[32:34])
		f.DstPort = binary.BigEndian.Uint16(r[34:36])
		f.TCPFlags = r[37]
		f.Proto = r[38]
		f.ToS = r[39]
		f.SrcAS = uint32(binary.BigEndian.Uint16(r[40:42]))
		f.DstAS = uint32(binary.BigEndian.Uint16(r[42:44]))
		out = append(out, f)
	}
	return out
}

func (c *Collector) ParseNetFlowV5(data []byte, exporter string) []model.Flow {
	c.mu.Lock(); s := c.stats(exporter); s.Packets++; c.mu.Unlock()
	flows := ParseNetFlowV5(data, exporter)
	c.mu.Lock(); c.stats(exporter).NetFlowV5 += uint64(len(flows)); c.stats(exporter).Flows += uint64(len(flows)); c.mu.Unlock()
	return flows
}

func (c *Collector) ParseNetFlowV9(data []byte, exporter string) []model.Flow {
	if len(data) < 20 || binary.BigEndian.Uint16(data[0:2]) != 9 {
		return nil
	}
	c.mu.Lock(); s := c.stats(exporter); s.Packets++; c.mu.Unlock()
	sourceID := binary.BigEndian.Uint32(data[16:20])
	var out []model.Flow
	off := 20
	for off+4 <= len(data) {
		fsID := binary.BigEndian.Uint16(data[off : off+2])
		fsLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		if fsLen < 4 || off+fsLen > len(data) {
			c.mu.Lock(); c.stats(exporter).Errors++; c.mu.Unlock()
			break
		}
		body := data[off+4 : off+fsLen]
		if fsID == 0 {
			c.parseNF9Template(body, exporter, sourceID)
		} else if fsID > 255 {
			out = append(out, c.parseNF9Data(body, exporter, sourceID, fsID)...)
		}
		off += fsLen
	}
	c.mu.Lock(); c.stats(exporter).NetFlowV9 += uint64(len(out)); c.stats(exporter).Flows += uint64(len(out)); c.mu.Unlock()
	return out
}

func (c *Collector) parseNF9Template(body []byte, exporter string, sourceID uint32) {
	p := 0
	for p+4 <= len(body) {
		tid := binary.BigEndian.Uint16(body[p : p+2])
		fcount := int(binary.BigEndian.Uint16(body[p+2 : p+4]))
		p += 4
		var fields []TemplateField
		for i := 0; i < fcount && p+4 <= len(body); i++ {
			fields = append(fields, TemplateField{Type: binary.BigEndian.Uint16(body[p : p+2]), Length: binary.BigEndian.Uint16(body[p+2 : p+4])})
			p += 4
		}
		c.setTemplate(templateKey{exporter, sourceID, tid}, fields)
	}
}

func (c *Collector) parseNF9Data(body []byte, exporter string, sourceID uint32, tid uint16) []model.Flow {
	fields, ok := c.getTemplate(templateKey{exporter, sourceID, tid})
	if !ok {
		return nil
	}
	recLen := 0
	for _, f := range fields {
		recLen += int(f.Length)
	}
	if recLen <= 0 {
		return nil
	}
	var out []model.Flow
	for p := 0; p+recLen <= len(body); p += recLen {
		f := newFlow(exporter, "netflow-v9")
		cur := p
		for _, tf := range fields {
			l := int(tf.Length)
			if cur+l > len(body) {
				break
			}
			vb := body[cur : cur+l]
			applyField(&f, tf.Type, vb)
			cur += l
		}
		if f.SrcAddr != "" || f.DstAddr != "" {
			out = append(out, f)
		}
	}
	return out
}

func (c *Collector) ParseIPFIX(data []byte, exporter string) []model.Flow {
	if len(data) < 16 || binary.BigEndian.Uint16(data[0:2]) != 10 {
		return nil
	}
	c.mu.Lock(); s := c.stats(exporter); s.Packets++; c.mu.Unlock()
	domain := binary.BigEndian.Uint32(data[12:16])
	var out []model.Flow
	off := 16
	for off+4 <= len(data) {
		setID := binary.BigEndian.Uint16(data[off : off+2])
		setLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		if setLen < 4 || off+setLen > len(data) {
			c.mu.Lock(); c.stats(exporter).Errors++; c.mu.Unlock()
			break
		}
		body := data[off+4 : off+setLen]
		if setID == 2 {
			c.parseIPFIXTemplate(body, exporter, domain)
		} else if setID > 255 {
			out = append(out, c.parseIPFIXData(body, exporter, domain, setID)...)
		}
		off += setLen
	}
	c.mu.Lock(); c.stats(exporter).IPFIX += uint64(len(out)); c.stats(exporter).Flows += uint64(len(out)); c.mu.Unlock()
	return out
}

func (c *Collector) parseIPFIXTemplate(body []byte, exporter string, domain uint32) {
	p := 0
	for p+4 <= len(body) {
		tid := binary.BigEndian.Uint16(body[p : p+2])
		fcount := int(binary.BigEndian.Uint16(body[p+2 : p+4]))
		p += 4
		var fields []TemplateField
		for i := 0; i < fcount && p+4 <= len(body); i++ {
			ft := binary.BigEndian.Uint16(body[p : p+2])
			fl := binary.BigEndian.Uint16(body[p+2 : p+4])
			p += 4
			if ft&0x8000 != 0 { // enterprise bit - skip PEN
				if p+4 > len(body) { break }
				p += 4
				ft = ft & 0x7fff
			}
			fields = append(fields, TemplateField{Type: ft, Length: fl})
		}
		c.setTemplate(templateKey{exporter, domain, tid}, fields)
	}
}

func (c *Collector) parseIPFIXData(body []byte, exporter string, domain uint32, tid uint16) []model.Flow {
	fields, ok := c.getTemplate(templateKey{exporter, domain, tid})
	if !ok {
		return nil
	}
	recLen := 0
	for _, f := range fields {
		if f.Length == 0xffff { return nil } // variable length not fully supported in baseline
		recLen += int(f.Length)
	}
	if recLen <= 0 {
		return nil
	}
	var out []model.Flow
	for p := 0; p+recLen <= len(body); p += recLen {
		f := newFlow(exporter, "ipfix")
		cur := p
		for _, tf := range fields {
			l := int(tf.Length)
			if l <= 0 || cur+l > len(body) {
				break
			}
			vb := body[cur : cur+l]
			applyField(&f, tf.Type, vb)
			cur += l
		}
		if f.SrcAddr != "" || f.DstAddr != "" {
			out = append(out, f)
		}
	}
	return out
}

func (c *Collector) ParseSFlow(data []byte, exporter string) []model.Flow {
	if len(data) < 28 || binary.BigEndian.Uint32(data[0:4]) != 5 {
		return nil
	}
	c.mu.Lock(); s := c.stats(exporter); s.Packets++; c.mu.Unlock()
	// sFlow v5 datagram header
	if len(data) < 24 { return nil }
	agentType := binary.BigEndian.Uint32(data[4:8])
	off := 8
	var agent string
	if agentType == 1 && len(data) >= off+4 {
		agent = net.IP(data[off : off+4]).String(); off += 4
	} else if agentType == 2 && len(data) >= off+16 {
		agent = net.IP(data[off : off+16]).String(); off += 16
	} else {
		agent = exporter
	}
	if len(data) < off+20 { return nil }
	// sub_agent_id(4) sequence(4) uptime(4) samples_count(4)
	off += 12
	samplesCount := binary.BigEndian.Uint32(data[off : off+4])
	off += 4
	var out []model.Flow
	for i := uint32(0); i < samplesCount && off+8 <= len(data); i++ {
		sampleType := binary.BigEndian.Uint32(data[off : off+4])
		sampleLen := binary.BigEndian.Uint32(data[off+4 : off+8])
		off += 8
		if sampleLen < 4 || off+int(sampleLen) > len(data) { break }
		body := data[off : off+int(sampleLen)]
		if sampleType == 1 { // FLOW_SAMPLE
			if len(body) < 32 { off += int(sampleLen); continue }
			// sequence(4) source_id_type(4) source_id_value(4) sampling_rate(4) sample_pool(4) drops(4) input(4) output(4) flow_records_count(4)
			flowRecords := binary.BigEndian.Uint32(body[28:32])
			recOff := 32
			for j := uint32(0); j < flowRecords && recOff+8 <= len(body); j++ {
				recType := binary.BigEndian.Uint32(body[recOff : recOff+4])
				recLen := binary.BigEndian.Uint32(body[recOff+4 : recOff+8])
				recOff += 8
				if recLen < 4 || recOff+int(recLen) > len(body) { break }
				recBody := body[recOff : recOff+int(recLen)]
				recOff += int(recLen)
				f := newFlow(exporter, "sflow-v5")
				f.SrcAddr = agent
				f.DstAddr = exporter
				f.Packets = 1
				if recType == 2 { // IPV4 flow record
					if len(recBody) >= 36 {
						// ip_version(1) header_length(1) tos(1) length(2) fragment(1) ttl(1) proto(1) src_ip(4) dst_ip(4) src_port(2) dst_port(2) tcp_flags(1) ip_size(4) router_ip(4)
						f.Proto = recBody[6]
						f.SrcAddr = net.IP(recBody[8:12]).String()
						f.DstAddr = net.IP(recBody[12:16]).String()
						f.SrcPort = binary.BigEndian.Uint16(recBody[16:18])
						f.DstPort = binary.BigEndian.Uint16(recBody[18:20])
						f.TCPFlags = recBody[20]
						f.Bytes = uint64(binary.BigEndian.Uint32(recBody[24:28]))
					}
				} else if recType == 1 { // ETHERNET
					f.Proto = 0
				}
				if f.SrcAddr != "" || f.DstAddr != "" {
					out = append(out, f)
				}
			}
		} else if sampleType == 2 { // COUNTERS_SAMPLE
			// basic counter sample: just mark
			f := newFlow(exporter, "sflow-v5-counter")
			f.SrcAddr = agent
			f.DstAddr = exporter
			f.Bytes = uint64(len(body))
			out = append(out, f)
		}
		off += int(sampleLen)
	}
	c.mu.Lock(); c.stats(exporter).SFlow += uint64(len(out)); c.stats(exporter).Flows += uint64(len(out)); c.mu.Unlock()
	return out
}

func (c *Collector) ParseJFlow(data []byte, exporter string) []model.Flow {
	// Juniper J-Flow is NetFlow v5/v9 encapsulated; attempt v5 then v9.
	if flows := c.ParseNetFlowV5(data, exporter); len(flows) > 0 {
		for i := range flows { flows[i].Protocol = "jflow-v5" }
		return flows
	}
	if flows := c.ParseNetFlowV9(data, exporter); len(flows) > 0 {
		for i := range flows { flows[i].Protocol = "jflow-v9" }
		return flows
	}
	return nil
}

func (c *Collector) ParseNetStream(data []byte, exporter string) []model.Flow {
	// Huawei NetStream: NetStream v5/v9/IPFIX; try v5 then v9 then IPFIX.
	if flows := c.ParseNetFlowV5(data, exporter); len(flows) > 0 {
		for i := range flows { flows[i].Protocol = "netstream-v5" }
		return flows
	}
	if flows := c.ParseNetFlowV9(data, exporter); len(flows) > 0 {
		for i := range flows { flows[i].Protocol = "netstream-v9" }
		return flows
	}
	if flows := c.ParseIPFIX(data, exporter); len(flows) > 0 {
		for i := range flows { flows[i].Protocol = "netstream-ipfix" }
		return flows
	}
	return nil
}

func applyField(f *model.Flow, t uint16, vb []byte) {
	switch t {
	case 1: f.Bytes += u(vb)
	case 2: f.Packets += u(vb)
	case 4: f.Proto = uint8(u(vb))
	case 5: f.ToS = uint8(u(vb))
	case 6: f.TCPFlags = uint8(u(vb))
	case 7: f.SrcPort = uint16(u(vb))
	case 8: f.SrcAddr = ipStr(vb)
	case 10: f.InputIf = uint32(u(vb))
	case 11: f.DstPort = uint16(u(vb))
	case 12: f.DstAddr = ipStr(vb)
	case 14: f.OutputIf = uint32(u(vb))
	case 15: f.NextHop = ipStr(vb)
	case 16: f.SrcAS = uint32(u(vb))
	case 17: f.DstAS = uint32(u(vb))
	case 27: f.SrcAddr = ipStr(vb) // IPv6
	case 28: f.DstAddr = ipStr(vb) // IPv6
	case 62: f.NextHop = ipStr(vb) // IPv6 next hop
	}
}
