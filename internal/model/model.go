package model

import "time"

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

type SNMPMetric struct {
	Timestamp time.Time `json:"timestamp"`
	Target    string    `json:"target"`
	OID       string    `json:"oid"`
	Name      string    `json:"name"`
	Value     float64   `json:"value"`
}

type Alert struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Severity  string    `json:"severity"`
	Source    string    `json:"source"`
	Message   string    `json:"message"`
	Meta      map[string]any `json:"meta,omitempty"`
}
