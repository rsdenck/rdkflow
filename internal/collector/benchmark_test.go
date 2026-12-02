package collector

import (
	"encoding/binary"
	"testing"
)

func benchNF5(n int) []byte {
	pkt := make([]byte, 24+n*48)
	binary.BigEndian.PutUint16(pkt[0:2], 5)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(n))
	for i := 0; i < n; i++ {
		r := pkt[24+i*48:]
		copy(r[0:4], []byte{10, 0, 0, byte(i + 1)})
		copy(r[4:8], []byte{10, 0, 0, byte(i + 2)})
		binary.BigEndian.PutUint32(r[16:20], uint32(i+1))
		binary.BigEndian.PutUint32(r[20:24], uint32(1500))
		binary.BigEndian.PutUint16(r[32:34], uint16(1000+i))
		binary.BigEndian.PutUint16(r[34:36], 80)
		r[38] = 6
	}
	return pkt
}

func BenchmarkNetFlowV5_100(b *testing.B) {
	pkt := benchNF5(100)
	c := New()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.ParseNetFlowV5(pkt, "192.0.2.1:2055")
	}
}

func BenchmarkNetFlowV5_1000(b *testing.B) {
	pkt := benchNF5(1000)
	c := New()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.ParseNetFlowV5(pkt, "192.0.2.1:2055")
	}
}

func benchNF9() []byte {
	// Header(20) + Template(20) + Data(10)
	pkt := make([]byte, 50)
	binary.BigEndian.PutUint16(pkt[0:2], 9)
	binary.BigEndian.PutUint16(pkt[2:4], 2)
	binary.BigEndian.PutUint32(pkt[16:20], 7)
	binary.BigEndian.PutUint16(pkt[20:22], 0)
	binary.BigEndian.PutUint16(pkt[22:24], 20)
	binary.BigEndian.PutUint16(pkt[24:26], 256)
	binary.BigEndian.PutUint16(pkt[26:28], 2)
	binary.BigEndian.PutUint16(pkt[28:30], 8); binary.BigEndian.PutUint16(pkt[30:32], 4)
	binary.BigEndian.PutUint16(pkt[32:34], 11); binary.BigEndian.PutUint16(pkt[34:36], 2)
	binary.BigEndian.PutUint16(pkt[40:42], 256)
	binary.BigEndian.PutUint16(pkt[42:44], 10)
	copy(pkt[44:48], []byte{172, 16, 0, 1})
	binary.BigEndian.PutUint16(pkt[48:50], 443)
	return pkt
}

func BenchmarkNetFlowV9(b *testing.B) {
	pkt := benchNF9()
	c := New()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.ParseNetFlowV9(pkt, "192.0.2.2:9995")
	}
}

func benchIPFIX() []byte {
	pkt := make([]byte, 46)
	binary.BigEndian.PutUint16(pkt[0:2], 10)
	binary.BigEndian.PutUint16(pkt[2:4], 52)
	binary.BigEndian.PutUint32(pkt[12:16], 9)
	binary.BigEndian.PutUint16(pkt[16:18], 2)
	binary.BigEndian.PutUint16(pkt[18:20], 20)
	binary.BigEndian.PutUint16(pkt[20:22], 256)
	binary.BigEndian.PutUint16(pkt[22:24], 2)
	binary.BigEndian.PutUint16(pkt[24:26], 8); binary.BigEndian.PutUint16(pkt[26:28], 4)
	binary.BigEndian.PutUint16(pkt[28:30], 11); binary.BigEndian.PutUint16(pkt[30:32], 2)
	binary.BigEndian.PutUint16(pkt[36:38], 256)
	binary.BigEndian.PutUint16(pkt[38:40], 10)
	copy(pkt[40:44], []byte{192, 168, 10, 1})
	binary.BigEndian.PutUint16(pkt[44:46], 993)
	return pkt
}

func BenchmarkIPFIX(b *testing.B) {
	pkt := benchIPFIX()
	c := New()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.ParseIPFIX(pkt, "192.0.2.3:4739")
	}
}

func benchSFlow() []byte {
	pkt := make([]byte, 60)
	binary.BigEndian.PutUint32(pkt[0:4], 5)
	binary.BigEndian.PutUint32(pkt[4:8], 1)
	copy(pkt[8:12], []byte{10, 0, 0, 1})
	binary.BigEndian.PutUint32(pkt[12:16], 0)
	binary.BigEndian.PutUint32(pkt[16:20], 1)
	binary.BigEndian.PutUint32(pkt[20:24], 1000)
	binary.BigEndian.PutUint32(pkt[24:28], 1000)
	binary.BigEndian.PutUint32(pkt[28:32], 1000)
	binary.BigEndian.PutUint32(pkt[32:36], 1)
	binary.BigEndian.PutUint32(pkt[36:40], 1)
	binary.BigEndian.PutUint32(pkt[40:44], 1)
	binary.BigEndian.PutUint32(pkt[44:48], 1)
	binary.BigEndian.PutUint32(pkt[48:52], 2)
	binary.BigEndian.PutUint32(pkt[52:56], 20)
	copy(pkt[56:60], []byte{10, 0, 0, 1})
	return pkt
}

func BenchmarkSFlow(b *testing.B) {
	pkt := benchSFlow()
	c := New()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.ParseSFlow(pkt, "192.0.2.4:6343")
	}
}
