package main

import (
	"strings"
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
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

func main() {
	iface := os.Getenv("RDKPCAP_IFACE")
	if iface == "" { iface = "ens256" }
	endpoint := os.Getenv("RDKFLOW_ENDPOINT")
	if endpoint == "" { endpoint = "http://127.0.0.1:9500/api/ingest/flows" }
	if strings.HasSuffix(endpoint, "/api/ingest/flow") { endpoint += "s" }
	h, err := pcap.OpenLive(iface, 1600, true, pcap.BlockForever)
	if err != nil { log.Fatal(err) }
	defer h.Close()
	log.Printf("rdkpcapd capturing on %s -> %s", iface, endpoint)

	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{MaxIdleConns: 10, MaxIdleConnsPerHost: 10, IdleConnTimeout: 30 * time.Second}}
	ch := make(chan Flow, 4096)
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		batch := make([]Flow, 0, 256)
		flush := func() {
			if len(batch) == 0 { return }
			b, _ := json.Marshal(batch)
			req, _ := http.NewRequest("POST", endpoint, bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err == nil { resp.Body.Close() }
			batch = batch[:0]
		}
		for {
			select {
			case f := <-ch:
				batch = append(batch, f)
				if len(batch) >= 200 { flush() }
			case <-ticker.C:
				flush()
			}
		}
	}()

	src := gopacket.NewPacketSource(h, h.LinkType())
	for pkt := range src.Packets() {
		nl := pkt.NetworkLayer(); tl := pkt.TransportLayer()
		if nl == nil || tl == nil { continue }
		f := Flow{ID: time.Now().UTC().Format("20060102150405.000000000"), Timestamp: time.Now().UTC(), Bytes: uint64(len(pkt.Data())), Packets: 1, Exporter: iface, Protocol: "pcap"}
		if ip4, ok := nl.(*layers.IPv4); ok { f.SrcAddr = ip4.SrcIP.String(); f.DstAddr = ip4.DstIP.String(); f.Proto = uint8(ip4.Protocol) }
		if tcp, ok := tl.(*layers.TCP); ok { f.SrcPort = uint16(tcp.SrcPort); f.DstPort = uint16(tcp.DstPort) }
		if udp, ok := tl.(*layers.UDP); ok { f.SrcPort = uint16(udp.SrcPort); f.DstPort = uint16(udp.DstPort) }
		select { case ch <- f: default: } // drop if buffer full
	}
}
