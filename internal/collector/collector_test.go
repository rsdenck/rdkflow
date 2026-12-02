package collector

import (
	"encoding/binary"
	"testing"
)

func TestParseNetFlowV9(t *testing.T) {
	c := New()
	// Build NFv9 template: header(20) + template flowset(id=0,len=20) + data flowset(id=256,len=16)
	pkt := make([]byte, 20+20+16)
	binary.BigEndian.PutUint16(pkt[0:2], 9)   // version
	binary.BigEndian.PutUint16(pkt[2:4], 2)   // count
	binary.BigEndian.PutUint32(pkt[16:20], 1) // sourceID
	// template flowset at 20
	binary.BigEndian.PutUint16(pkt[20:22], 0)  // template flowset
	binary.BigEndian.PutUint16(pkt[22:24], 20) // length
	binary.BigEndian.PutUint16(pkt[24:26], 256) // template id
	binary.BigEndian.PutUint16(pkt[26:28], 3)   // field count
	// fields: srcAddr(8,len4), dstAddr(12,len4), dstPort(11,len2)
	binary.BigEndian.PutUint16(pkt[28:30], 8); binary.BigEndian.PutUint16(pkt[30:32], 4)
	binary.BigEndian.PutUint16(pkt[32:34], 12); binary.BigEndian.PutUint16(pkt[34:36], 4)
	binary.BigEndian.PutUint16(pkt[36:38], 11); binary.BigEndian.PutUint16(pkt[38:40], 2)
	// data flowset at 40
	binary.BigEndian.PutUint16(pkt[40:42], 256)
	binary.BigEndian.PutUint16(pkt[42:44], 16) // header+12
	copy(pkt[44:48], []byte{10,1,1,1})
	copy(pkt[48:52], []byte{10,1,1,2})
	binary.BigEndian.PutUint16(pkt[52:54], 443)

	flows := c.ParseNetFlowV9(pkt, "192.0.2.1:9995")
	if len(flows) != 1 { t.Fatalf("expected 1 flow, got %d", len(flows)) }
	if flows[0].SrcAddr != "10.1.1.1" || flows[0].DstAddr != "10.1.1.2" || flows[0].DstPort != 443 {
		t.Fatalf("unexpected flow: %+v", flows[0])
	}
	if flows[0].Protocol != "netflow-v9" { t.Fatalf("proto: %s", flows[0].Protocol) }
}

func TestParseIPFIX(t *testing.T) {
	c := New()
	// IPFIX header 16 + template set 20 + data set 16
	pkt := make([]byte, 16+20+16)
	binary.BigEndian.PutUint16(pkt[0:2], 10)
	binary.BigEndian.PutUint16(pkt[2:4], 52)
	binary.BigEndian.PutUint32(pkt[12:16], 1) // domain
	// template set
	binary.BigEndian.PutUint16(pkt[16:18], 2)
	binary.BigEndian.PutUint16(pkt[18:20], 20)
	binary.BigEndian.PutUint16(pkt[20:22], 256)
	binary.BigEndian.PutUint16(pkt[22:24], 3)
	binary.BigEndian.PutUint16(pkt[24:26], 8); binary.BigEndian.PutUint16(pkt[26:28], 4)
	binary.BigEndian.PutUint16(pkt[28:30], 12); binary.BigEndian.PutUint16(pkt[30:32], 4)
	binary.BigEndian.PutUint16(pkt[32:34], 7); binary.BigEndian.PutUint16(pkt[34:36], 2)
	// data set
	binary.BigEndian.PutUint16(pkt[36:38], 256)
	binary.BigEndian.PutUint16(pkt[38:40], 16)
	copy(pkt[40:44], []byte{192,168,1,1})
	copy(pkt[44:48], []byte{192,168,1,2})
	binary.BigEndian.PutUint16(pkt[48:50], 12345)

	flows := c.ParseIPFIX(pkt, "192.0.2.2:4739")
	if len(flows) != 1 { t.Fatalf("expected 1 flow, got %d", len(flows)) }
	if flows[0].SrcAddr != "192.168.1.1" || flows[0].DstAddr != "192.168.1.2" || flows[0].SrcPort != 12345 { t.Fatalf("unexpected: %+v", flows[0]) }
	if flows[0].Protocol != "ipfix" { t.Fatalf("proto: %s", flows[0].Protocol) }
}
