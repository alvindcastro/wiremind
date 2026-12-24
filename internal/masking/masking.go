// Package masking turns captured evidence into records that are safe to send to
// a cloud model.
//
// Addresses, names, URLs, and other packet text become keyed tokens such as
// "ip-private-3f9a2c41d07e". A value has the same token throughout one capture,
// so a model can still follow a host across flows, but only the holder of the key
// and the evidence can turn a token back.
//
// The masked types in views.go list what may leave. A field added to the models
// stays private until someone adds it there.
package masking

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// KeySize is the required key length in bytes.
const KeySize = 32

// Masker masks the evidence of one job. It is not safe for concurrent use.
type Masker struct {
	key    []byte
	issued map[string]string // token to real value
}

// New returns a Masker for one job. The same key and job always give the same
// tokens. Different jobs give different tokens, so a model provider cannot follow
// a host from one capture to the next.
func New(key []byte, jobID string) (*Masker, error) {
	if len(key) < KeySize {
		return nil, fmt.Errorf("masking: key is %d bytes, need %d", len(key), KeySize)
	}
	return &Masker{key: sum(key, "job", jobID), issued: map[string]string{}}, nil
}

// Resolve returns the real value behind a token this Masker has issued. To
// resolve a token from an earlier run, mask the same job's evidence first.
//
// Never offer this to a model: it undoes the masking.
func (m *Masker) Resolve(token string) (string, bool) {
	value, ok := m.issued[token]
	return value, ok
}

// Forget drops the tokens issued so far, so masking a large job does not keep every
// value in memory. New tokens for the same values stay the same.
func (m *Masker) Forget() {
	clear(m.issued)
}

// IP masks an address. The label says what kind of address it was.
func (m *Masker) IP(ip net.IP) string {
	if len(ip) == 0 {
		return ""
	}
	kind := "ip-public"
	switch {
	case ip.IsMulticast(), ip.Equal(net.IPv4bcast):
		kind = "ip-multicast"
	case ip.IsLoopback(), ip.IsLinkLocalUnicast(), ip.IsUnspecified():
		kind = "ip-local"
	case ip.IsPrivate():
		kind = "ip-private"
	}
	return m.token(kind, ip.String())
}

// Name masks a DNS name. Hosts under one registered domain share its token, and
// a public top-level domain stays readable: "host-….domain-….com".
func (m *Masker) Name(name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" {
		return ""
	}
	if ip := net.ParseIP(name); ip != nil {
		return m.IP(ip)
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return m.token("name", name)
	}

	masked := m.token("domain", domain)
	// Show only the last label, and only when it is a real top-level domain. The
	// full public suffix can hold a private label under wildcard rules.
	tld := domain[strings.LastIndexByte(domain, '.')+1:]
	if _, icann := publicsuffix.PublicSuffix(tld); icann {
		masked = m.issue(masked+"."+tld, domain)
	}
	if name != domain {
		masked = m.issue(m.token("host", name)+"."+masked, name)
	}
	return masked
}

// Host masks an HTTP Host value and keeps its port.
func (m *Masker) Host(host string) string {
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		return m.Name(strings.Trim(host, "[]"))
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return m.token("data", host)
	}
	masked := m.Name(name)
	if masked == "" {
		return m.token("data", host)
	}
	return m.issue(masked+":"+port, host)
}

func (m *Masker) token(kind, value string) string {
	if value == "" {
		return ""
	}
	return m.issue(kind+"-"+hex.EncodeToString(sum(m.key, kind, value)[:6]), value)
}

func (m *Masker) issue(token, value string) string {
	m.issued[token] = value
	return token
}

func sum(key []byte, kind, value string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(kind + "\x00" + value))
	return mac.Sum(nil)
}
