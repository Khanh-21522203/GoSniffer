package parser

import (
	"encoding/binary"
	"net"

	"gosniffer/internal/model"
)

const (
	ethernetHeaderLen = 14
	ipv4MinHeaderLen  = 20
	ipv6HeaderLen     = 40
)

// Parse extracts minimal network/transport metadata needed for milestone 1 output.
func Parse(raw model.RawPacketEvent) model.EnrichedPacketEvent {
	e := model.EnrichedPacketEvent{
		SchemaVersion:     model.SchemaVersionV1,
		Timestamp:         raw.Timestamp.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"),
		Interface:         raw.Interface,
		TransportProtocol: "other",
		PacketLength:      raw.CaptureLength,
		ParseStatus:       "ok",
	}

	data := raw.Data
	if len(data) < ethernetHeaderLen {
		e.ParseStatus = "truncated_l2"
		return e
	}

	offset := ethernetHeaderLen
	etherType := binary.BigEndian.Uint16(data[12:14])

	if etherType == 0x8100 || etherType == 0x88A8 {
		if len(data) < ethernetHeaderLen+4 {
			e.ParseStatus = "truncated_vlan"
			return e
		}
		offset += 4
		etherType = binary.BigEndian.Uint16(data[16:18])
	}

	switch etherType {
	case 0x0800:
		parseIPv4(data, offset, &e)
	case 0x86DD:
		parseIPv6(data, offset, &e)
	default:
		e.ParseStatus = "unsupported_l3"
	}

	return e
}

func parseIPv4(frame []byte, l3Offset int, e *model.EnrichedPacketEvent) {
	if len(frame) < l3Offset+ipv4MinHeaderLen {
		e.ParseStatus = "truncated_ipv4"
		return
	}

	version := frame[l3Offset] >> 4
	if version != 4 {
		e.ParseStatus = "invalid_ipv4"
		return
	}

	ihl := int(frame[l3Offset]&0x0F) * 4
	if ihl < ipv4MinHeaderLen || len(frame) < l3Offset+ihl {
		e.ParseStatus = "truncated_ipv4_header"
		return
	}

	proto := frame[l3Offset+9]
	e.SrcIP = net.IP(frame[l3Offset+12 : l3Offset+16]).String()
	e.DstIP = net.IP(frame[l3Offset+16 : l3Offset+20]).String()

	parseTransport(frame[l3Offset+ihl:], proto, e)
}

func parseIPv6(frame []byte, l3Offset int, e *model.EnrichedPacketEvent) {
	if len(frame) < l3Offset+ipv6HeaderLen {
		e.ParseStatus = "truncated_ipv6"
		return
	}

	nextHeader := frame[l3Offset+6]
	e.SrcIP = net.IP(frame[l3Offset+8 : l3Offset+24]).String()
	e.DstIP = net.IP(frame[l3Offset+24 : l3Offset+40]).String()

	parseTransport(frame[l3Offset+ipv6HeaderLen:], nextHeader, e)
}

func parseTransport(payload []byte, proto byte, e *model.EnrichedPacketEvent) {
	switch proto {
	case 6:
		e.TransportProtocol = "tcp"
		if len(payload) < 20 {
			e.ParseStatus = "truncated_tcp"
			return
		}
		e.SrcPort = binary.BigEndian.Uint16(payload[0:2])
		e.DstPort = binary.BigEndian.Uint16(payload[2:4])

		dataOffset := int(payload[12]>>4) * 4
		if dataOffset < 20 || dataOffset > len(payload) {
			e.ParseStatus = "invalid_tcp_header"
			return
		}
		e.TransportPayload = append([]byte(nil), payload[dataOffset:]...)
	case 17:
		e.TransportProtocol = "udp"
		if len(payload) < 8 {
			e.ParseStatus = "truncated_udp"
			return
		}
		e.SrcPort = binary.BigEndian.Uint16(payload[0:2])
		e.DstPort = binary.BigEndian.Uint16(payload[2:4])
		e.TransportPayload = append([]byte(nil), payload[8:]...)
	default:
		e.TransportProtocol = "other"
	}
}
