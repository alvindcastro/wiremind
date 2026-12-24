package parser

import (
	"testing"

	"github.com/google/gopacket/layers"
)

// The API documents short names, and the DNS agent matches on NXDOMAIN.
func TestDNSResponseCodesUseShortNames(t *testing.T) {
	for code, want := range map[layers.DNSResponseCode]string{
		layers.DNSResponseCodeNoErr: "NOERROR", layers.DNSResponseCodeFormErr: "FORMERR",
		layers.DNSResponseCodeServFail: "SERVFAIL", layers.DNSResponseCodeNXDomain: "NXDOMAIN",
		layers.DNSResponseCodeNotImp: "NOTIMP", layers.DNSResponseCodeRefused: "REFUSED", 200: "RCODE200",
	} {
		if got := dnsResponseCodeName(code); got != want {
			t.Errorf("code %d: expected %s, got %s", code, want, got)
		}
	}
}
