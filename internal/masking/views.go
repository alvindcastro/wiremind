package masking

import (
	"mime"
	"net"
	"strings"
	"time"

	"wiremind/internal/models"
)

// Everything in this file may be sent to a cloud model. Before adding a field,
// check that its value cannot come from a packet, a file name, or a private feed.

// Job is a job without its file paths or error text, which can name a client.
type Job struct {
	ID          string           `json:"id"`
	Status      models.JobStatus `json:"status"`
	PacketCount int              `json:"packet_count"`
	FlowCount   int              `json:"flow_count"`
	CreatedAt   time.Time        `json:"created_at"`
	UpdatedAt   time.Time        `json:"updated_at"`
}

// Threat says how bad an indicator is and what kind of source said so. City,
// network owner, feed names, and tags are left out.
type Threat struct {
	Malicious bool     `json:"malicious"`
	Score     int      `json:"score"`
	Country   string   `json:"country,omitempty"`
	Severity  string   `json:"severity,omitempty"`
	MatchedBy []string `json:"matched_by,omitempty"` // ioc_feed, virustotal, abuseipdb
}

type Flow struct {
	FlowID          string           `json:"flow_id"`
	SrcIP           string           `json:"src_ip"`
	SrcPort         uint16           `json:"src_port"`
	DstIP           string           `json:"dst_ip"`
	DstPort         uint16           `json:"dst_port"`
	Protocol        string           `json:"protocol"`
	State           models.FlowState `json:"state"`
	StartTime       time.Time        `json:"start_time"`
	LastSeen        time.Time        `json:"last_seen"`
	PacketCount     int              `json:"packet_count"`
	ByteCount       int64            `json:"byte_count"`
	EntropyScore    float64          `json:"entropy_score"`
	IsBeacon        bool             `json:"is_beacon"`
	BeaconInterval  float64          `json:"beacon_interval_s,omitempty"`
	BeaconJitter    float64          `json:"beacon_jitter,omitempty"`
	Retransmissions int              `json:"retransmissions,omitempty"`
	RSTCount        int              `json:"rst_count,omitempty"`
	Blocked         bool             `json:"blocked,omitempty"`
	ThreatReasons   []string         `json:"threat_reasons,omitempty"`
	SrcThreat       *Threat          `json:"src_threat,omitempty"`
	DstThreat       *Threat          `json:"dst_threat,omitempty"`
}

type DNSQuestion struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type DNSAnswer struct {
	Name string `json:"name"`
	Type string `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
}

type DNSEvent struct {
	FlowID     string        `json:"flow_id"`
	Timestamp  time.Time     `json:"timestamp"`
	IsResponse bool          `json:"is_response"`
	RCode      string        `json:"rcode"`
	Questions  []DNSQuestion `json:"questions,omitempty"`
	Answers    []DNSAnswer   `json:"answers,omitempty"`
	Threats    []*Threat     `json:"threats,omitempty"`
}

type TLSEvent struct {
	FlowID       string    `json:"flow_id"`
	Timestamp    time.Time `json:"timestamp"`
	Version      string    `json:"version"`
	SNI          string    `json:"sni"`
	CipherSuites []string  `json:"cipher_suites,omitempty"`
	Threat       *Threat   `json:"threat,omitempty"`
}

// HTTPEvent has no headers: they carry credentials and cookies.
type HTTPEvent struct {
	FlowID      string    `json:"flow_id"`
	Timestamp   time.Time `json:"timestamp"`
	Direction   string    `json:"direction"`
	Method      string    `json:"method,omitempty"`
	Host        string    `json:"host,omitempty"`
	URL         string    `json:"url,omitempty"`
	UserAgent   string    `json:"user_agent,omitempty"`    // a known client, or "other"
	UserAgentID string    `json:"user_agent_id,omitempty"` // tells two agents apart
	StatusCode  int       `json:"status_code,omitempty"`
	ContentType string    `json:"content_type,omitempty"`
	BodySize    int64     `json:"body_size"`
	Threat      *Threat   `json:"threat,omitempty"`
}

type ICMPEvent struct {
	FlowID    string    `json:"flow_id"`
	Timestamp time.Time `json:"timestamp"`
	SrcIP     string    `json:"src_ip"`
	DstIP     string    `json:"dst_ip"`
	TypeName  string    `json:"type_name"`
	Size      int       `json:"size"`
	SrcThreat *Threat   `json:"src_threat,omitempty"`
	DstThreat *Threat   `json:"dst_threat,omitempty"`
}

// Finding has no description or details: they repeat names as free text.
type Finding struct {
	Type        string    `json:"type"`
	Agent       string    `json:"agent"`
	Severity    string    `json:"severity"`
	Confidence  float64   `json:"confidence"`
	Timestamp   time.Time `json:"timestamp,omitzero"`
	FlowID      string    `json:"flow_id,omitempty"`
	SrcIP       string    `json:"src_ip,omitempty"`
	DestIP      string    `json:"dest_ip,omitempty"`
	Query       string    `json:"query,omitempty"`
	SNI         string    `json:"sni,omitempty"`
	Host        string    `json:"host,omitempty"`
	UserAgent   string    `json:"user_agent,omitempty"`
	UserAgentID string    `json:"user_agent_id,omitempty"`
	Cipher      string    `json:"cipher,omitempty"`
	Techniques  []string  `json:"mitre_techniques,omitempty"`
}

func MaskJob(j models.Job) Job {
	return Job{
		ID: j.ID, Status: j.Status, PacketCount: j.PacketCount, FlowCount: j.FlowCount,
		CreatedAt: j.CreatedAt.UTC(), UpdatedAt: j.UpdatedAt.UTC(),
	}
}

func (m *Masker) Flow(f models.EnrichedFlow) Flow {
	out := Flow{
		FlowID: m.token("flow", f.FlowID),
		SrcIP:  m.IP(net.IP(f.Flow.SrcIP)), SrcPort: f.Flow.SrcPort,
		DstIP: m.IP(net.IP(f.Flow.DstIP)), DstPort: f.Flow.DstPort,
		Protocol: f.Flow.Protocol, State: f.Flow.State,
		StartTime: f.Flow.StartTime.UTC(), LastSeen: f.Flow.LastSeen.UTC(),
		PacketCount: f.Flow.PacketCount, ByteCount: f.Flow.ByteCount,
		EntropyScore: f.EntropyScore, IsBeacon: f.IsBeacon,
		BeaconInterval: f.BeaconInterval, BeaconJitter: f.BeaconJitter,
		ThreatReasons: f.ThreatReasons,
		SrcThreat:     maskThreat(f.SrcThreat), DstThreat: maskThreat(f.DstThreat),
	}
	if f.FlowHealth != nil {
		out.Retransmissions = f.FlowHealth.Retransmissions
		out.RSTCount = f.FlowHealth.RSTCount
		out.Blocked = f.FlowHealth.Blocked
	}
	return out
}

func (m *Masker) DNS(e models.EnrichedDNSEvent) DNSEvent {
	out := DNSEvent{
		FlowID: m.token("flow", e.Event.FlowID), Timestamp: e.Event.Timestamp.UTC(),
		IsResponse: e.Event.IsResponse, RCode: e.Event.RCode,
	}
	for _, q := range e.Event.Questions {
		out.Questions = append(out.Questions, DNSQuestion{Name: m.Name(q.Name), Type: q.Type})
	}
	for _, a := range e.Event.Answers {
		out.Answers = append(out.Answers, DNSAnswer{Name: m.Name(a.Name), Type: a.Type, TTL: a.TTL, Data: m.answerData(a)})
	}
	for i := range e.DomainThreats {
		out.Threats = append(out.Threats, maskThreat(&e.DomainThreats[i]))
	}
	return out
}

func (m *Masker) answerData(a models.DNSAnswer) string {
	switch a.Type {
	case "A", "AAAA", "CNAME", "NS", "PTR":
		return m.Name(a.Data)
	default:
		return m.token("data", a.Data)
	}
}

func (m *Masker) TLS(e models.EnrichedTLSEvent) TLSEvent {
	return TLSEvent{
		FlowID: m.token("flow", e.Event.FlowID), Timestamp: e.Event.Timestamp.UTC(),
		Version: e.Event.Version, SNI: m.Name(e.Event.SNI), CipherSuites: e.Event.CipherSuites,
		Threat: maskThreat(e.SNIThreat),
	}
}

func (m *Masker) HTTP(e models.EnrichedHTTPEvent) HTTPEvent {
	direction := "request"
	if e.Event.Direction == "response" {
		direction = "response"
	}
	return HTTPEvent{
		FlowID: m.token("flow", e.Event.FlowID), Timestamp: e.Event.Timestamp.UTC(), Direction: direction,
		Method: known(e.Event.Method, httpMethods), Host: m.Host(e.Event.Host), URL: m.token("url", e.Event.URL),
		UserAgent: userAgentFamily(e.Event.UserAgent), UserAgentID: m.token("ua", e.Event.UserAgent),
		StatusCode: e.Event.StatusCode, ContentType: contentType(e.Event.ContentType), BodySize: e.Event.BodySize,
		Threat: maskThreat(e.HostThreat),
	}
}

func (m *Masker) ICMP(e models.EnrichedICMPEvent) ICMPEvent {
	return ICMPEvent{
		FlowID: m.token("flow", e.Event.FlowID), Timestamp: e.Event.Timestamp.UTC(),
		SrcIP: m.IP(net.IP(e.Event.SrcIP)), DstIP: m.IP(net.IP(e.Event.DstIP)),
		TypeName: e.Event.TypeName, Size: e.Event.Size,
		SrcThreat: maskThreat(e.SrcThreat), DstThreat: maskThreat(e.DstThreat),
	}
}

func (m *Masker) Finding(f models.Finding) Finding {
	out := Finding{
		Type: f.Type, Agent: f.Agent, Severity: f.Severity, Confidence: f.Confidence,
		Timestamp: f.Timestamp.UTC(), FlowID: m.token("flow", f.FlowID),
		SrcIP: m.Name(f.SrcIP), DestIP: m.Name(f.DestIP),
		Query: m.Name(f.Query), SNI: m.Name(f.SNI), Host: m.Host(f.Host),
		UserAgent: userAgentFamily(f.UserAgent), UserAgentID: m.token("ua", f.UserAgent), Cipher: f.Cipher,
	}
	for _, ref := range f.MITRERefs {
		out.Techniques = append(out.Techniques, ref.TechniqueID)
	}
	return out
}

func maskThreat(t *models.ThreatContext) *Threat {
	if t == nil {
		return nil
	}
	out := &Threat{Malicious: t.IsMalicious, Score: t.ThreatScore}
	if t.Geo != nil {
		out.Country = t.Geo.CountryCode
	}
	worst := 0
	for _, match := range t.IOCMatches {
		if rank := severityRank[match.Severity]; rank > worst {
			worst, out.Severity = rank, string(match.Severity)
		}
	}
	if len(t.IOCMatches) > 0 {
		out.MatchedBy = append(out.MatchedBy, "ioc_feed")
	}
	for _, intel := range t.ThreatIntel {
		if intel.Malicious && (intel.Source == "virustotal" || intel.Source == "abuseipdb") {
			out.MatchedBy = append(out.MatchedBy, intel.Source)
		}
	}
	return out
}

var severityRank = map[models.IOCSeverity]int{
	models.IOCSeverityLow: 1, models.IOCSeverityMedium: 2, models.IOCSeverityHigh: 3, models.IOCSeverityCritical: 4,
}

var httpMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE", "PROPFIND"}

var contentTypes = []string{
	"text/html", "text/plain", "text/css", "text/xml", "text/javascript",
	"application/javascript", "application/json", "application/xml", "application/pdf", "application/zip",
	"application/octet-stream", "application/x-msdownload", "application/x-dosexec", "application/ocsp-response",
	"application/x-www-form-urlencoded", "application/vnd.ms-cab-compressed", "multipart/form-data",
	"image/gif", "image/jpeg", "image/png",
}

// userAgents maps text found in a User-Agent to a client name. Order matters:
// PowerShell also claims to be Mozilla.
var userAgents = []struct{ contains, name string }{
	{"powershell", "powershell"}, {"curl", "curl"}, {"wget", "wget"},
	{"python-requests", "python-requests"}, {"python-urllib", "python-urllib"},
	{"go-http-client", "go-http-client"}, {"certutil", "certutil"},
	{"microsoft bits", "microsoft-bits"}, {"microsoft-cryptoapi", "microsoft-cryptoapi"},
	{"microsoft ncsi", "microsoft-ncsi"}, {"nmap", "nmap"}, {"sqlmap", "sqlmap"}, {"nikto", "nikto"},
	{"mozilla", "browser"},
}

func known(value string, allowed []string) string {
	if value == "" {
		return ""
	}
	for _, a := range allowed {
		if value == a {
			return a
		}
	}
	return "other"
}

func contentType(value string) string {
	if value == "" {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		return "other"
	}
	return known(mediaType, contentTypes)
}

func userAgentFamily(value string) string {
	if value == "" {
		return ""
	}
	lower := strings.ToLower(value)
	for _, ua := range userAgents {
		if strings.Contains(lower, ua.contains) {
			return ua.name
		}
	}
	return "other"
}
