package collector

import (
	"encoding/binary"
	"testing"
)

func TestParseNetFlowV5(t *testing.T) {
	pkt := make([]byte, 24+48)
	binary.BigEndian.PutUint16(pkt[0:2], 5)  // version
	binary.BigEndian.PutUint16(pkt[2:4], 1)  // count
	// record
	copy(pkt[24+0:24+4], []byte{10, 0, 0, 1})
	copy(pkt[24+4:24+8], []byte{10, 0, 0, 2})
	binary.BigEndian.PutUint32(pkt[24+16:24+20], 3)    // packets
	binary.BigEndian.PutUint32(pkt[24+20:24+24], 1500) // bytes
	binary.BigEndian.PutUint16(pkt[24+32:24+34], 1234) // src port
	binary.BigEndian.PutUint16(pkt[24+34:24+36], 80)   // dst port
	pkt[24+38] = 6                                     // tcp

	flows := ParseNetFlowV5(pkt, "192.0.2.1:2055")
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}
	f := flows[0]
	if f.SrcAddr != "10.0.0.1" || f.DstAddr != "10.0.0.2" {
		t.Fatalf("unexpected addrs: %+v", f)
	}
	if f.SrcPort != 1234 || f.DstPort != 80 || f.Proto != 6 {
		t.Fatalf("unexpected ports/proto: %+v", f)
	}
	if f.Bytes != 1500 || f.Packets != 3 {
		t.Fatalf("unexpected counters: %+v", f)
	}
	if f.Protocol != "netflow-v5" {
		t.Fatalf("unexpected protocol: %s", f.Protocol)
	}
}

func TestParseNetFlowV5_Invalid(t *testing.T) {
	if flows := ParseNetFlowV5([]byte{0, 9}, "x"); len(flows) != 0 {
		t.Fatalf("expected empty")
	}
}
