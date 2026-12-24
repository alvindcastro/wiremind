package parser

import (
	"net"
	"slices"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// tlsPacket builds one packet that ends with the given TLS payload. Nothing follows it in
// memory, so a parser that reads past the end panics, as it would on a real capture.
func tlsPacket(t testing.TB, payload []byte) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: make(net.HardwareAddr, 6), DstMAC: make(net.HardwareAddr, 6), EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.IP{10, 0, 0, 2}}
	tcp := &layers.TCP{SrcPort: 50000, DstPort: 443, PSH: true, ACK: true}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, options, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, len(buf.Bytes()))
	copy(raw, buf.Bytes())
	return gopacket.NewPacket(raw, layers.LayerTypeEthernet, gopacket.NoCopy)
}

// clientHello builds a TLS payload with one cipher suite and the given supported_versions data.
func clientHello(versions ...byte) []byte {
	hello := append([]byte{3, 3}, make([]byte, 32)...)     // legacy version, random
	hello = append(hello, 0, 0, 2, 0x13, 0x01, 1, 0)       // no session, TLS_AES_128_GCM_SHA256, no compression
	hello = append(hello, 0, byte(len(versions)+4))        // extensions
	hello = append(hello, 0, 0x2b, 0, byte(len(versions))) // supported_versions
	hello = append(hello, versions...)
	header := []byte{0x16, 3, 1, 0, byte(len(hello) + 4), 1, 0, 0, byte(len(hello))}
	return append(header, hello...)
}

// A list that claims to be longer than the packet used to stop the whole process.
func TestExtractTLSReadsOnlyCompleteVersions(t *testing.T) {
	for name, test := range map[string]struct {
		versions []byte
		want     []string
		version  string
	}{
		"complete":              {[]byte{4, 3, 4, 3, 3}, []string{"TLS 1.3", "TLS 1.2"}, "TLS 1.3"},
		"half a version":        {[]byte{2, 3}, nil, "TLS 1.2"},
		"cut in the second one": {[]byte{4, 3, 4, 3}, []string{"TLS 1.3"}, "TLS 1.3"},
		"only a length":         {[]byte{255}, nil, "TLS 1.2"},
		"no data":               {nil, nil, "TLS 1.2"},
	} {
		t.Run(name, func(t *testing.T) {
			event := extractTLS(tlsPacket(t, clientHello(test.versions...)))
			if event == nil {
				t.Fatal("expected an event")
			}
			if !slices.Equal(event.SupportedVersions, test.want) || event.Version != test.version {
				t.Errorf("expected %v and version %q, got %v and %q", test.want, test.version, event.SupportedVersions, event.Version)
			}
			if !slices.Equal(event.CipherSuites, []string{"TLS_AES_128_GCM_SHA256"}) {
				t.Errorf("unexpected cipher suites %v", event.CipherSuites)
			}
		})
	}
}

// Captures hold whatever was on the network, so no payload may panic.
func FuzzExtractTLS(f *testing.F) {
	f.Add(clientHello(4, 3, 4, 3, 3))
	f.Add(clientHello(2, 3))
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) <= 1400 {
			extractTLS(tlsPacket(t, payload))
		}
	})
}

// TODO: add tls-handshake.pcap to testdata/ to enable these tests.

func TestExtractTLS_ClientHello_SNI(t *testing.T) {
	t.Skip("requires tls-handshake.pcap fixture — pending")
}

func TestExtractTLS_ClientHello_CipherSuites(t *testing.T) {
	t.Skip("requires tls-handshake.pcap fixture — pending")
}

func TestExtractTLS_ClientHello_Version(t *testing.T) {
	t.Skip("requires tls-handshake.pcap fixture — pending")
}

func TestExtractTLS_NonTLS_ReturnsNil(t *testing.T) {
	t.Skip("requires tls-handshake.pcap fixture — pending")
}
