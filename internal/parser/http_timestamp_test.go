package parser

import (
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func tcpPacket(t *testing.T, seen time.Time, fromClient bool, seq uint32, syn bool, payload string) gopacket.Packet {
	t.Helper()
	client, server := net.IP{10, 0, 0, 1}, net.IP{93, 184, 216, 34}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: client, DstIP: server}
	tcp := &layers.TCP{SrcPort: 50000, DstPort: 80, Seq: seq, SYN: syn, ACK: !syn, Window: 65535}
	if !fromClient {
		ip.SrcIP, ip.DstIP = server, client
		tcp.SrcPort, tcp.DstPort = 80, 50000
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("checksum layer: %v", err)
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	pkt := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	pkt.Metadata().Timestamp = seen
	return pkt
}

func TestHTTPEventsCarryCaptureTime(t *testing.T) {
	start := time.Date(2024, 7, 30, 12, 0, 0, 0, time.UTC)
	at := func(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }

	first := "GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n"
	secondHead := "GET /two HTTP/1.1\r\nHost: a.ex"
	secondTail := "ample\r\n\r\n"
	response := "HTTP/1.1 204 No Content\r\n\r\n"

	ha := newHTTPAssembler()
	for _, pkt := range []gopacket.Packet{
		tcpPacket(t, at(0), true, 100, true, ""),
		tcpPacket(t, at(0), false, 500, true, ""),
		tcpPacket(t, at(1), true, 101, false, first),
		tcpPacket(t, at(2), false, 501, false, response),
		// Second request on the same connection, split across two packets.
		tcpPacket(t, at(60), true, 101+uint32(len(first)), false, secondHead),
		tcpPacket(t, at(61), true, 101+uint32(len(first)+len(secondHead)), false, secondTail),
	} {
		ha.update(pkt)
	}

	got := map[string]time.Time{}
	for _, evt := range ha.flush() {
		got[evt.Direction+evt.URL] = evt.Timestamp
	}
	for event, want := range map[string]time.Time{"request/one": at(1), "response": at(2), "request/two": at(60)} {
		if !got[event].Equal(want) {
			t.Errorf("%s: expected capture time %s, got %s", event, want, got[event])
		}
	}
}
