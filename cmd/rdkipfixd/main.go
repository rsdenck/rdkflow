package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type Flow struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	SrcAddr   string    `json:"src_addr"`
	DstAddr   string    `json:"dst_addr"`
	SrcPort   uint16    `json:"src_port"`
	DstPort   uint16    `json:"dst_port"`
	Proto     uint8     `json:"proto"`
	Bytes     uint64    `json:"bytes"`
	Packets   uint64    `json:"packets"`
	Exporter  string    `json:"exporter"`
	Protocol  string    `json:"protocol"`
}

type templateKey struct { exporter string; sourceID uint32; templateID uint16 }
type templateField struct { Type uint16; Length uint16 }
var tplMu sync.RWMutex
var templates = map[templateKey][]templateField{}

func postFlow(endpoint string, f Flow) {
	b, _ := json.Marshal(f)
	req, _ := http.NewRequest("POST", endpoint, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	http.DefaultClient.Do(req)
}

func ipStr(b []byte) string {
	if len(b)==4 { return net.IP(b).String() }
	if len(b)==16 { return net.IP(b).String() }
	return ""
}

func u(b []byte) uint64 {
	switch len(b) {
	case 1: return uint64(b[0])
	case 2: return uint64(binary.BigEndian.Uint16(b))
	case 4: return uint64(binary.BigEndian.Uint32(b))
	case 8: return binary.BigEndian.Uint64(b)
	default: return 0
	}
}

func parseNF5(data []byte, exporter string, endpoint string) {
	if len(data) < 24 || binary.BigEndian.Uint16(data[0:2]) != 5 { return }
	count := int(binary.BigEndian.Uint16(data[2:4]))
	for i := 0; i < count && 24+i*48+48 <= len(data); i++ {
		r := data[24+i*48:]
		postFlow(endpoint, Flow{
			ID: fmt.Sprintf("%d-%d", time.Now().UnixNano(), i), Timestamp: time.Now().UTC(),
			SrcAddr: net.IP(r[0:4]).String(), DstAddr: net.IP(r[4:8]).String(),
			SrcPort: binary.BigEndian.Uint16(r[32:34]), DstPort: binary.BigEndian.Uint16(r[34:36]),
			Proto: r[38], Packets: uint64(binary.BigEndian.Uint32(r[16:20])), Bytes: uint64(binary.BigEndian.Uint32(r[20:24])),
			Exporter: exporter, Protocol: "netflow-v5",
		})
	}
}

func parseNF9(data []byte, exporter string, endpoint string) {
	if len(data) < 20 || binary.BigEndian.Uint16(data[0:2]) != 9 { return }
	sourceID := binary.BigEndian.Uint32(data[16:20])
	off := 20
	for off+4 <= len(data) {
		fsID := binary.BigEndian.Uint16(data[off:off+2])
		fsLen := int(binary.BigEndian.Uint16(data[off+2:off+4]))
		if fsLen < 4 || off+fsLen > len(data) { break }
		body := data[off+4 : off+fsLen]
		if fsID == 0 { // template
			p := 0
			for p+4 <= len(body) {
				tid := binary.BigEndian.Uint16(body[p:p+2]); fcount := int(binary.BigEndian.Uint16(body[p+2:p+4])); p += 4
				var fields []templateField
				for i:=0; i<fcount && p+4<=len(body); i++ { fields = append(fields, templateField{Type: binary.BigEndian.Uint16(body[p:p+2]), Length: binary.BigEndian.Uint16(body[p+2:p+4])}); p+=4 }
				tplMu.Lock(); templates[templateKey{exporter,sourceID,tid}] = fields; tplMu.Unlock()
			}
		} else if fsID > 255 { // data
			tplMu.RLock(); fields, ok := templates[templateKey{exporter,sourceID,fsID}]; tplMu.RUnlock()
			if ok {
				recLen := 0; for _,f := range fields { recLen += int(f.Length) }
				if recLen > 0 {
					for p := 0; p+recLen <= len(body); p += recLen {
						f := Flow{ID: fmt.Sprintf("%d-%d", time.Now().UnixNano(), p), Timestamp: time.Now().UTC(), Exporter: exporter, Protocol: "netflow-v9"}
						cur := p
						for _,tf := range fields {
							l := int(tf.Length); if cur+l > len(body) { break }
							vb := body[cur:cur+l]
							switch tf.Type {
							case 1: f.Bytes += u(vb)
							case 2: f.Packets += u(vb)
							case 4: f.Proto = uint8(u(vb))
							case 7: f.SrcPort = uint16(u(vb))
							case 8: f.SrcAddr = ipStr(vb)
							case 11: f.DstPort = uint16(u(vb))
							case 12: f.DstAddr = ipStr(vb)
							case 27: f.SrcAddr = ipStr(vb)
							case 28: f.DstAddr = ipStr(vb)
							}
							cur += l
						}
						if f.SrcAddr != "" || f.DstAddr != "" { postFlow(endpoint, f) }
					}
				}
			}
		}
		off += fsLen
	}
}

func parseIPFIX(data []byte, exporter string, endpoint string) {
	if len(data) < 16 || binary.BigEndian.Uint16(data[0:2]) != 10 { return }
	domain := binary.BigEndian.Uint32(data[12:16])
	off := 16
	for off+4 <= len(data) {
		setID := binary.BigEndian.Uint16(data[off:off+2])
		setLen := int(binary.BigEndian.Uint16(data[off+2:off+4]))
		if setLen < 4 || off+setLen > len(data) { break }
		body := data[off+4:off+setLen]
		if setID == 2 { // template
			p := 0
			for p+4 <= len(body) {
				tid := binary.BigEndian.Uint16(body[p:p+2]); fcount := int(binary.BigEndian.Uint16(body[p+2:p+4])); p+=4
				var fields []templateField
				for i:=0; i<fcount && p+4<=len(body); i++ {
					ft := binary.BigEndian.Uint16(body[p:p+2]); fl := binary.BigEndian.Uint16(body[p+2:p+4]); p+=4
					if ft&0x8000 != 0 { p+=4; ft = ft & 0x7fff } // enterprise bit skip PEN
					fields = append(fields, templateField{Type: ft, Length: fl})
				}
				tplMu.Lock(); templates[templateKey{exporter,domain,tid}] = fields; tplMu.Unlock()
			}
		} else if setID > 255 {
			tplMu.RLock(); fields, ok := templates[templateKey{exporter,domain,setID}]; tplMu.RUnlock()
			if ok {
				recLen := 0; for _,f := range fields { recLen += int(f.Length) }
				if recLen > 0 {
					for p := 0; p+recLen <= len(body); p += recLen {
						f := Flow{ID: fmt.Sprintf("%d-%d", time.Now().UnixNano(), p), Timestamp: time.Now().UTC(), Exporter: exporter, Protocol: "ipfix"}
						cur := p
						for _,tf := range fields {
							l := int(tf.Length); if cur+l > len(body) || l<=0 { break }
							vb := body[cur:cur+l]
							switch tf.Type {
							case 1: f.Bytes += u(vb)
							case 2: f.Packets += u(vb)
							case 4: f.Proto = uint8(u(vb))
							case 7: f.SrcPort = uint16(u(vb))
							case 8: f.SrcAddr = ipStr(vb)
							case 11: f.DstPort = uint16(u(vb))
							case 12: f.DstAddr = ipStr(vb)
							case 27: f.SrcAddr = ipStr(vb)
							case 28: f.DstAddr = ipStr(vb)
							}
							cur += l
						}
						if f.SrcAddr != "" || f.DstAddr != "" { postFlow(endpoint, f) }
					}
				}
			}
		}
		off += setLen
	}
}

func listenUDP(addr, endpoint string) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil { log.Printf("rdkipfixd listen error %s: %v", addr, err); return }
	log.Printf("rdkipfixd listening on %s -> %s (nfv5/nfv9/ipfix/sflow)", addr, endpoint)
	buf := make([]byte, 65535)
	for {
		n, raddr, err := pc.ReadFrom(buf)
		if err != nil { continue }
		data := make([]byte, n); copy(data, buf[:n])
		if len(data) < 2 { continue }
		version := binary.BigEndian.Uint16(data[0:2])
		exporter := raddr.String()
		switch version {
		case 5: parseNF5(data, exporter, endpoint)
		case 9: parseNF9(data, exporter, endpoint)
		case 10: parseIPFIX(data, exporter, endpoint)
		default:
			// sFlow v5 often starts with version 0x00000005 in 4 bytes; basic mark
			if len(data)>=4 && binary.BigEndian.Uint32(data[0:4]) == 5 {
				postFlow(endpoint, Flow{ID: fmt.Sprintf("%d", time.Now().UnixNano()), Timestamp: time.Now().UTC(), Exporter: exporter, Protocol: "sflow-v5", Bytes: uint64(len(data)), Packets: 1})
			}
		}
	}
}

func main() {
	endpoint := "http://127.0.0.1:9500/api/ingest/flow"
	if v := os.Getenv("RDKFLOW_ENDPOINT"); v != "" { endpoint = v }
	ports := []string{":2055", ":4739", ":6343"}
	if v := os.Getenv("RDKIPFIX_LISTEN"); v != "" {
		parts := strings.Split(v, ",")
		ports = []string{}
		for _, x := range parts { x = strings.TrimSpace(x); if x != "" { ports = append(ports, x) } }
	}
	for i, p := range ports {
		if i == len(ports)-1 { listenUDP(p, endpoint) } else { go listenUDP(p, endpoint) }
	}
}
