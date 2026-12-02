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
	"time"
)

type Flow struct {
	ID string `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	SrcAddr string `json:"src_addr"`
	DstAddr string `json:"dst_addr"`
	SrcPort uint16 `json:"src_port"`
	DstPort uint16 `json:"dst_port"`
	Proto uint8 `json:"proto"`
	Bytes uint64 `json:"bytes"`
	Packets uint64 `json:"packets"`
	Exporter string `json:"exporter"`
	Protocol string `json:"protocol"`
}

func postFlow(endpoint string, f Flow) {
	b, _ := json.Marshal(f)
	http.Post(endpoint, "application/json", bytes.NewReader(b))
}

func parseNF5(data []byte, exporter string, endpoint string) {
	if len(data) < 24 { return }
	version := binary.BigEndian.Uint16(data[0:2])
	if version != 5 { return }
	count := int(binary.BigEndian.Uint16(data[2:4]))
	for i := 0; i < count && 24+i*48+48 <= len(data); i++ {
		r := data[24+i*48:]
		f := Flow{
			ID: fmt.Sprintf("%d-%d", time.Now().UnixNano(), i),
			Timestamp: time.Now().UTC(),
			SrcAddr: net.IP(r[0:4]).String(),
			DstAddr: net.IP(r[4:8]).String(),
			SrcPort: binary.BigEndian.Uint16(r[32:34]),
			DstPort: binary.BigEndian.Uint16(r[34:36]),
			Proto: r[38],
			Packets: uint64(binary.BigEndian.Uint32(r[16:20])),
			Bytes: uint64(binary.BigEndian.Uint32(r[20:24])),
			Exporter: exporter,
			Protocol: "netflow-v5",
		}
		postFlow(endpoint, f)
	}
}

func main() {
	listen := ":2055"
	if v := os.Getenv("RDKIPFIX_LISTEN"); v != "" { listen = v }
	endpoint := "http://127.0.0.1:9500/api/ingest/flow"
	if v := os.Getenv("RDKFLOW_ENDPOINT"); v != "" { endpoint = v }
	pc, err := net.ListenPacket("udp", listen)
	if err != nil { log.Fatal(err) }
	log.Printf("rdkipfixd listening on %s -> %s", listen, endpoint)
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil { continue }
		parseNF5(buf[:n], addr.String(), endpoint)
	}
}
