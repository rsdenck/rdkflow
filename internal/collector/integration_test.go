package collector

import (
	"encoding/binary"
	"testing"
)

// generateNF5 builds a synthetic NetFlow v5 datagram with n records.
func generateNF5(n int) []byte {
	pkt := make([]byte, 24+n*48)
	binary.BigEndian.PutUint16(pkt[0:2], 5)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(n))
	for i := 0; i < n; i++ {
		r := pkt[24+i*48:]
		copy(r[0:4], []byte{10, 0, 0, byte(i + 1)})
		copy(r[4:8], []byte{10, 0, 0, byte(i + 2)})
		binary.BigEndian.PutUint32(r[16:20], uint32(i+1))  // packets
		binary.BigEndian.PutUint32(r[20:24], uint32(1500)) // bytes
		binary.BigEndian.PutUint16(r[32:34], uint16(1000+i)) // src port
		binary.BigEndian.PutUint16(r[34:36], 80)             // dst port
		r[38] = 6 // tcp
	}
	return pkt
}

func TestIntegrationNetFlowV5MultipleRecords(t *testing.T) {
	c := New()
	pkt := generateNF5(3)
	flows := c.ParseNetFlowV5(pkt, "192.0.2.10:2055")
	if len(flows) != 3 {
		t.Fatalf("expected 3 flows, got %d", len(flows))
	}
	if flows[0].SrcAddr != "10.0.0.1" || flows[2].DstAddr != "10.0.0.4" {
		t.Fatalf("unexpected addresses: %+v", flows)
	}
	totalBytes := uint64(0)
	for _, f := range flows { totalBytes += f.Bytes }
	if totalBytes != 4500 { t.Fatalf("expected 4500 bytes, got %d", totalBytes) }
}

func TestIntegrationNetFlowV9FullCycle(t *testing.T) {
	c := New()
	// Header(20) + Template(20) + Data(4 header + 6 body = 10)
	pkt := make([]byte, 20+20+10)
	binary.BigEndian.PutUint16(pkt[0:2], 9)
	binary.BigEndian.PutUint16(pkt[2:4], 2)
	binary.BigEndian.PutUint32(pkt[16:20], 7)
	// Template flowset: id=0, len=20, template id=256, 2 fields
	binary.BigEndian.PutUint16(pkt[20:22], 0)
	binary.BigEndian.PutUint16(pkt[22:24], 20)
	binary.BigEndian.PutUint16(pkt[24:26], 256)
	binary.BigEndian.PutUint16(pkt[26:28], 2)
	binary.BigEndian.PutUint16(pkt[28:30], 8); binary.BigEndian.PutUint16(pkt[30:32], 4)
	binary.BigEndian.PutUint16(pkt[32:34], 11); binary.BigEndian.PutUint16(pkt[34:36], 2)
	// Data flowset: id=256, len=10 (4 header + 6 body)
	binary.BigEndian.PutUint16(pkt[40:42], 256)
	binary.BigEndian.PutUint16(pkt[42:44], 10)
	copy(pkt[44:48], []byte{172, 16, 0, 1}) // srcAddr
	binary.BigEndian.PutUint16(pkt[48:50], 443) // dstPort

	flows := c.ParseNetFlowV9(pkt, "192.0.2.20:9995")
	if len(flows) != 1 { t.Fatalf("expected 1 flow, got %d", len(flows)) }
	f := flows[0]
	if f.SrcAddr != "172.16.0.1" || f.DstAddr != "" || f.DstPort != 443 {
		t.Fatalf("unexpected: %+v", f)
	}
	if f.Protocol != "netflow-v9" { t.Fatalf("proto: %s", f.Protocol) }
}

func TestIntegrationIPFIXFullCycle(t *testing.T) {
	c := New()
	// Header(16) + Template(20) + Data(4 header + 6 body = 10)
	pkt := make([]byte, 16+20+10)
	binary.BigEndian.PutUint16(pkt[0:2], 10)
	binary.BigEndian.PutUint16(pkt[2:4], 52)
	binary.BigEndian.PutUint32(pkt[12:16], 9)
	// Template set: id=2, len=20, template id=256, 2 fields
	binary.BigEndian.PutUint16(pkt[16:18], 2)
	binary.BigEndian.PutUint16(pkt[18:20], 20)
	binary.BigEndian.PutUint16(pkt[20:22], 256)
	binary.BigEndian.PutUint16(pkt[22:24], 2)
	binary.BigEndian.PutUint16(pkt[24:26], 8); binary.BigEndian.PutUint16(pkt[26:28], 4)
	binary.BigEndian.PutUint16(pkt[28:30], 11); binary.BigEndian.PutUint16(pkt[30:32], 2)
	// Data set: id=256, len=10
	binary.BigEndian.PutUint16(pkt[36:38], 256)
	binary.BigEndian.PutUint16(pkt[38:40], 10)
	copy(pkt[40:44], []byte{192, 168, 10, 1}) // srcAddr
	binary.BigEndian.PutUint16(pkt[44:46], 993) // dstPort

	flows := c.ParseIPFIX(pkt, "192.0.2.30:4739")
	if len(flows) != 1 { t.Fatalf("expected 1 flow, got %d", len(flows)) }
	f := flows[0]
	if f.SrcAddr != "192.168.10.1" || f.DstPort != 993 {
		t.Fatalf("unexpected: %+v", f)
	}
	if f.Protocol != "ipfix" { t.Fatalf("proto: %s", f.Protocol) }
}

func TestIntegrationTemplateExpiration(t *testing.T) {
	c := New()
	c.templateTTL = 0 // expire immediately
	pkt := make([]byte, 20+20+10)
	binary.BigEndian.PutUint16(pkt[0:2], 9)
	binary.BigEndian.PutUint16(pkt[2:4], 2)
	binary.BigEndian.PutUint32(pkt[16:20], 11)
	binary.BigEndian.PutUint16(pkt[20:22], 0)
	binary.BigEndian.PutUint16(pkt[22:24], 20)
	binary.BigEndian.PutUint16(pkt[24:26], 256)
	binary.BigEndian.PutUint16(pkt[26:28], 1)
	binary.BigEndian.PutUint16(pkt[28:30], 8); binary.BigEndian.PutUint16(pkt[30:32], 4)
	binary.BigEndian.PutUint16(pkt[40:42], 256)
	binary.BigEndian.PutUint16(pkt[42:44], 10)
	copy(pkt[44:48], []byte{1, 2, 3, 4})
	binary.BigEndian.PutUint16(pkt[48:50], 80)

	_ = c.ParseNetFlowV9(pkt, "192.0.2.40:9995")
	flows := c.ParseNetFlowV9(pkt, "192.0.2.40:9995")
	if len(flows) != 0 {
		t.Fatalf("expected 0 flows (template expired), got %d", len(flows))
	}
}

func TestIntegrationMalformedPackets(t *testing.T) {
	c := New()
	if flows := c.ParseNetFlowV5([]byte{0, 5}, "x"); len(flows) != 0 { t.Fatalf("expected 0") }
	if flows := c.ParseNetFlowV9([]byte{0, 5, 0, 0}, "x"); len(flows) != 0 { t.Fatalf("expected 0") }
	if flows := c.ParseIPFIX([]byte{0, 9, 0, 0}, "x"); len(flows) != 0 { t.Fatalf("expected 0") }
	if flows := c.ParseSFlow([]byte{0, 0, 0, 9}, "x"); len(flows) != 0 { t.Fatalf("expected 0") }
}
