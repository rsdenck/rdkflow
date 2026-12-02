package main

import (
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

func post(endpoint string, f Flow) { b, _ := json.Marshal(f); http.Post(endpoint, "application/json", bytes.NewReader(b)) }

func main() {
	iface := os.Getenv("RDKPCAP_IFACE"); if iface == "" { iface = "ens256" }
	endpoint := os.Getenv("RDKFLOW_ENDPOINT"); if endpoint == "" { endpoint = "http://127.0.0.1:9500/api/ingest/flow" }
	h, err := pcap.OpenLive(iface, 1600, true, pcap.BlockForever)
	if err != nil { log.Fatal(err) }
	defer h.Close()
	log.Printf("rdkpcapd capturing on %s -> %s", iface, endpoint)
	src := gopacket.NewPacketSource(h, h.LinkType())
	for pkt := range src.Packets() {
		nl := pkt.NetworkLayer(); tl := pkt.TransportLayer()
		if nl == nil || tl == nil { continue }
		f := Flow{ID: time.Now().UTC().Format("20060102150405.000000000"), Timestamp: time.Now().UTC(), Bytes: uint64(len(pkt.Data())), Packets: 1, Exporter: iface, Protocol: "pcap"}
		if ip4, ok := nl.(*layers.IPv4); ok { f.SrcAddr = ip4.SrcIP.String(); f.DstAddr = ip4.DstIP.String(); f.Proto = uint8(ip4.Protocol) }
		if tcp, ok := tl.(*layers.TCP); ok { f.SrcPort = uint16(tcp.SrcPort); f.DstPort = uint16(tcp.DstPort) }
		if udp, ok := tl.(*layers.UDP); ok { f.SrcPort = uint16(udp.SrcPort); f.DstPort = uint16(udp.DstPort) }
		post(endpoint, f)
	}
}
