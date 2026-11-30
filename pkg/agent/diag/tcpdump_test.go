package diag

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestDecodePacketFrameIncludesTCPTimestamps(t *testing.T) {
	tsBuf := make([]byte, 8)
	binary.BigEndian.PutUint32(tsBuf[0:4], 528443895)
	binary.BigEndian.PutUint32(tsBuf[4:8], 0)

	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x52, 0x54, 0x00, 0x57, 0xca, 0x88},
		DstMAC:       net.HardwareAddr{0x14, 0x51, 0x7e, 0xcd, 0xda, 0x83},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip4 := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    net.IPv4(192, 168, 118, 202),
		DstIP:    net.IPv4(192, 168, 118, 80),
	}
	tcp := &layers.TCP{
		SrcPort: 56384,
		DstPort: 18080,
		Seq:     1500932552,
		SYN:     true,
		Window:  65535,
		Options: []layers.TCPOption{
			{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x05, 0xb4}},
			{OptionType: layers.TCPOptionKindSACKPermitted, OptionLength: 2},
			{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 10, OptionData: tsBuf},
		},
	}
	_ = tcp.SetNetworkLayerForChecksum(ip4)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip4, tcp); err != nil {
		t.Fatalf("serialize failed: %v", err)
	}
	raw := buf.Bytes()
	ci := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(raw),
		Length:        len(raw),
	}
	frame := decodePacketFrame(1, "testcap123", "ens4", ci.Timestamp, ci, raw, layers.LinkTypeEthernet)
	if !strings.Contains(frame.Info, "[SYN] TSval=528443895 ") {
		t.Fatalf("expected TSval right after [SYN] in frame.Info, got: %s", frame.Info)
	}
}
