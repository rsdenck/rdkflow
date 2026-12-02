package collector

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"rdkflow/internal/model"
)

// ParseNetFlowV5 parses a NetFlow v5 datagram into normalized flow records.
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
		out = append(out, model.Flow{
			ID:        fmt.Sprintf("%d-%d", time.Now().UnixNano(), i),
			Timestamp: time.Now().UTC(),
			SrcAddr:   net.IP(r[0:4]).String(),
			DstAddr:   net.IP(r[4:8]).String(),
			SrcPort:   binary.BigEndian.Uint16(r[32:34]),
			DstPort:   binary.BigEndian.Uint16(r[34:36]),
			Proto:     r[38],
			Packets:   uint64(binary.BigEndian.Uint32(r[16:20])),
			Bytes:     uint64(binary.BigEndian.Uint32(r[20:24])),
			Exporter:  exporter,
			Protocol:  "netflow-v5",
		})
	}
	return out
}
