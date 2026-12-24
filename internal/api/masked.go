package api

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"wiremind/internal/masking"
	"wiremind/internal/models"
)

// The /masked endpoints serve evidence that may be sent to a cloud model. They
// return only types from the masking package, plus counts.
//
// They accept tokens but never real addresses or names. A model that could send
// real values would learn which token belongs to each one by trying them.

const (
	defaultMaskedLimit = 25
	maxMaskedLimit     = 100
	maxMaskedPageBytes = 32 << 10
	maskedTopItems     = 10
	maskedDetailItems  = 20
)

var (
	ipToken   = regexp.MustCompile(`^ip-(private|public|local|multicast)-[0-9a-f]{12}$`)
	flowToken = regexp.MustCompile(`^flow-[0-9a-f]{12}$`)
	nameToken = regexp.MustCompile(`^((host|domain|name)-[0-9a-f]{12}(\.domain-[0-9a-f]{12})?(\.[a-z0-9-]{1,63})?|ip-[a-z]+-[0-9a-f]{12})$`)
)

// maskedPage is one page of records. NextCursor is empty on the last page.
type maskedPage struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor string            `json:"next_cursor,omitempty"`

	limit int
	size  int
	after uint // ID of the last record on the page
}

// add puts a record on the page. It returns false, and sets NextCursor, when the
// page is full.
func (p *maskedPage) add(id uint, record any) bool {
	raw, err := json.Marshal(record)
	if err != nil {
		return true // masked types always encode
	}
	if len(p.Items) == p.limit || len(p.Items) > 0 && p.size+len(raw) > maxMaskedPageBytes {
		p.NextCursor = strconv.FormatUint(uint64(p.after), 10)
		return false
	}
	p.Items = append(p.Items, raw)
	p.size += len(raw)
	p.after = id
	return true
}

// maskedParams reads query parameters and keeps the first error. Errors never
// repeat the value, which could be a real address.
type maskedParams struct {
	url.Values
	err error
}

func (p *maskedParams) token(name string, pattern *regexp.Regexp, example string) string {
	value := p.Get(name)
	if value != "" && !pattern.MatchString(value) {
		p.fail("%s must be a token from an earlier result, such as %s. Real values are not accepted", name, example)
	}
	return value
}

func (p *maskedParams) number(name string, bits int) uint64 {
	value := p.Get(name)
	if value == "" {
		return 0
	}
	n, err := strconv.ParseUint(value, 10, bits)
	if err != nil {
		p.fail("%s is not a valid number", name)
	}
	return n
}

func (p *maskedParams) fail(format string, args ...any) {
	if p.err == nil {
		p.err = fmt.Errorf(format, args...)
	}
}

func (p *maskedParams) page() maskedPage {
	limit := p.number("limit", 31)
	if limit == 0 {
		limit = defaultMaskedLimit
	}
	return maskedPage{Items: []json.RawMessage{}, limit: int(min(limit, maxMaskedLimit)), after: uint(p.number("cursor", 63))}
}

// maskedRequest is a request for one job's evidence.
type maskedRequest struct {
	jobID  string
	mask   *masking.Masker
	params *maskedParams
}

func (s *Server) openMasked(w http.ResponseWriter, r *http.Request) (*maskedRequest, bool) {
	id, ok := s.requireStoredJob(w, r)
	if !ok {
		return nil, false
	}
	key, err := s.store.MaskingKey()
	if err == nil {
		var mask *masking.Masker
		if mask, err = masking.New(key, id); err == nil {
			return &maskedRequest{jobID: id, mask: mask, params: &maskedParams{Values: r.URL.Query()}}, true
		}
	}
	http.Error(w, "masking key unavailable", http.StatusInternalServerError)
	return nil, false
}

// respond writes the result, or the error that prevented it.
func (s *Server) respond(w http.ResponseWriter, result any, err error) {
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, result)
}

func (s *Server) handleMaskedJobs(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return
	}
	params := &maskedParams{Values: r.URL.Query()}
	page := params.page()
	if params.err != nil {
		http.Error(w, params.err.Error(), http.StatusBadRequest)
		return
	}
	jobs, err := s.store.GetJobs(page.limit)
	masked := make([]masking.Job, len(jobs))
	for i, job := range jobs {
		masked[i] = masking.MaskJob(job)
	}
	s.respond(w, map[string]any{"items": masked}, err)
}

func (s *Server) handleMaskedFlows(w http.ResponseWriter, r *http.Request) {
	req, ok := s.openMasked(w, r)
	if !ok {
		return
	}
	page := req.params.page()
	host := req.params.token("host", ipToken, "ip-private-12928bea6ece")
	port := uint16(req.params.number("port", 16))
	protocol := req.params.Get("protocol")
	flaggedOnly := req.params.Get("flagged_only") == "true"
	if req.params.err != nil {
		http.Error(w, req.params.err.Error(), http.StatusBadRequest)
		return
	}

	err := s.store.ScanFlows(r.Context(), req.jobID, page.after, func(f models.EnrichedFlow) bool {
		defer req.mask.Forget()
		flow := req.mask.Flow(f)
		if host != "" && flow.IPA != host && flow.IPB != host ||
			port != 0 && flow.PortA != port && flow.PortB != port ||
			protocol != "" && !strings.EqualFold(flow.Protocol, protocol) ||
			flaggedOnly && len(flow.ThreatReasons) == 0 {
			return true
		}
		return page.add(f.ID, flow)
	})
	s.respond(w, page, err)
}

func (s *Server) handleMaskedEvents(w http.ResponseWriter, r *http.Request) {
	req, ok := s.openMasked(w, r)
	if !ok {
		return
	}
	page := req.params.page()
	name := req.params.token("name", nameToken, "host-9bb406755b1c.domain-af8e3742d745.com")
	flowID := req.params.token("flow_id", flowToken, "flow-5d41402abc4b")
	kind := req.params.Get("type")
	if !slices.Contains([]string{"dns", "tls", "http", "icmp"}, kind) {
		req.params.fail("type must be dns, tls, http, or icmp")
	}
	if req.params.err != nil {
		http.Error(w, req.params.err.Error(), http.StatusBadRequest)
		return
	}

	err := s.scanMaskedEvents(r, req, []string{kind}, page.after, func(e maskedEvent) bool {
		if flowID != "" && e.flowID != flowID || name != "" && !slices.ContainsFunc(e.names, func(n string) bool { return coversName(name, n) }) {
			return true
		}
		return page.add(e.id, e.record)
	})
	s.respond(w, page, err)
}

// coversName reports whether a masked name is want, or a host under want. A port
// on the name is ignored.
func coversName(want, name string) bool {
	name, _, _ = strings.Cut(name, ":")
	return name == want || strings.HasSuffix(name, "."+want)
}

// maskedEvent is one protocol event with the masked names and addresses in it.
type maskedEvent struct {
	kind   string
	id     uint
	flowID string
	names  []string
	record any
}

// scanMaskedEvents visits the events of each kind in turn. Returning false from
// visit ends the current kind.
func (s *Server) scanMaskedEvents(r *http.Request, req *maskedRequest, kinds []string, after uint, visit func(maskedEvent) bool) error {
	send := func(e maskedEvent) bool {
		defer req.mask.Forget()
		return visit(e)
	}
	for _, kind := range kinds {
		var err error
		switch kind {
		case "dns":
			err = s.store.ScanDNS(r.Context(), req.jobID, after, func(e models.EnrichedDNSEvent) bool {
				m := req.mask.DNS(e)
				var names []string
				for _, q := range m.Questions {
					names = append(names, q.Name)
				}
				for _, a := range m.Answers {
					names = append(names, a.Name, a.Data)
				}
				return send(maskedEvent{kind, e.ID, m.FlowID, names, m})
			})
		case "tls":
			err = s.store.ScanTLS(r.Context(), req.jobID, after, func(e models.EnrichedTLSEvent) bool {
				m := req.mask.TLS(e)
				return send(maskedEvent{kind, e.ID, m.FlowID, []string{m.SNI}, m})
			})
		case "http":
			err = s.store.ScanHTTP(r.Context(), req.jobID, after, func(e models.EnrichedHTTPEvent) bool {
				m := req.mask.HTTP(e)
				return send(maskedEvent{kind, e.ID, m.FlowID, []string{m.Host}, m})
			})
		case "icmp":
			err = s.store.ScanICMP(r.Context(), req.jobID, after, func(e models.EnrichedICMPEvent) bool {
				m := req.mask.ICMP(e)
				return send(maskedEvent{kind, e.ID, m.FlowID, []string{m.SrcIP, m.DstIP}, m})
			})
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// latestFindings returns the findings of the newest agent run. The second result
// is nil when no agent has analyzed the job.
func (s *Server) latestFindings(jobID string) ([]models.Finding, *time.Time, error) {
	run, err := s.store.GetLatestAnalysisRun(jobID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	at := run.CreatedAt.UTC()
	return run.Findings, &at, nil
}

func (s *Server) handleMaskedFindings(w http.ResponseWriter, r *http.Request) {
	req, ok := s.openMasked(w, r)
	if !ok {
		return
	}
	page := req.params.page()
	kind := req.params.Get("type")
	if req.params.err != nil {
		http.Error(w, req.params.err.Error(), http.StatusBadRequest)
		return
	}
	findings, analyzedAt, err := s.latestFindings(req.jobID)
	for i, f := range findings {
		id := uint(i + 1)
		if id <= page.after || kind != "" && f.Type != kind {
			continue
		}
		if !page.add(id, req.mask.Finding(f)) {
			break
		}
	}
	s.respond(w, struct {
		Analyzed   bool       `json:"analyzed"`
		AnalyzedAt *time.Time `json:"analyzed_at,omitempty"`
		maskedPage
	}{analyzedAt != nil, analyzedAt, page}, err)
}

type tally struct {
	Name  string `json:"name"`
	Flows int    `json:"flows"`
	Bytes int64  `json:"bytes"`
}

type tallies map[string]*tally

func (t tallies) add(name string, bytes int64) {
	if t[name] == nil {
		t[name] = &tally{Name: name}
	}
	t[name].Flows++
	t[name].Bytes += bytes
}

// top returns the largest entries by bytes.
func (t tallies) top() []tally {
	all := make([]tally, 0, len(t))
	for _, entry := range t {
		all = append(all, *entry)
	}
	slices.SortFunc(all, func(a, b tally) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(b.Flows, a.Flows), cmp.Compare(a.Name, b.Name))
	})
	return all[:min(len(all), maskedTopItems)]
}

// servicePort names the port that likely belongs to the server: the lower of the
// two. Nothing records which end opened the connection.
func servicePort(f masking.Flow) string {
	return fmt.Sprintf("%d/%s", min(f.PortA, f.PortB), f.Protocol)
}

type findingCount struct {
	Type     string `json:"type"`
	Severity string `json:"severity"`
	Count    int    `json:"count"`
}

type captureOverview struct {
	Job          masking.Job           `json:"job"`
	Evidence     models.EvidenceCounts `json:"evidence"`
	FirstSeen    time.Time             `json:"first_seen,omitzero"`
	LastSeen     time.Time             `json:"last_seen,omitzero"`
	Protocols    []tally               `json:"protocols"`
	HostCount    int                   `json:"host_count"`
	TopHosts     []tally               `json:"top_hosts"`
	TopPorts     []tally               `json:"top_service_ports"`
	FlaggedFlows map[string]int        `json:"flagged_flows"` // by reason
	Analyzed     bool                  `json:"analyzed"`
	AnalyzedAt   *time.Time            `json:"analyzed_at,omitempty"`
	Findings     []findingCount        `json:"findings"`
}

func (s *Server) handleMaskedOverview(w http.ResponseWriter, r *http.Request) {
	req, ok := s.openMasked(w, r)
	if !ok {
		return
	}
	o, err := s.maskedOverview(r, req)
	s.respond(w, o, err)
}

func (s *Server) maskedOverview(r *http.Request, req *maskedRequest) (*captureOverview, error) {
	job, err := s.store.GetJob(req.jobID)
	if err != nil {
		return nil, err
	}
	o := &captureOverview{Job: masking.MaskJob(*job), FlaggedFlows: map[string]int{}, Findings: []findingCount{}}
	if o.Evidence, err = s.store.CountEvidence(req.jobID); err != nil {
		return nil, err
	}

	hosts, ports, protocols := tallies{}, tallies{}, tallies{}
	err = s.store.ScanFlows(r.Context(), req.jobID, 0, func(f models.EnrichedFlow) bool {
		defer req.mask.Forget()
		flow := req.mask.Flow(f)
		o.FirstSeen, o.LastSeen = widen(o.FirstSeen, o.LastSeen, flow)
		protocols.add(flow.Protocol, flow.ByteCount)
		hosts.add(flow.IPA, flow.ByteCount)
		if flow.IPB != flow.IPA {
			hosts.add(flow.IPB, flow.ByteCount)
		}
		if flow.PortA != 0 && flow.PortB != 0 {
			ports.add(servicePort(flow), flow.ByteCount)
		}
		for _, reason := range flow.ThreatReasons {
			o.FlaggedFlows[reason]++
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	o.HostCount, o.TopHosts, o.TopPorts, o.Protocols = len(hosts), hosts.top(), ports.top(), protocols.top()

	findings, analyzedAt, err := s.latestFindings(req.jobID)
	if err != nil {
		return nil, err
	}
	o.Analyzed, o.AnalyzedAt = analyzedAt != nil, analyzedAt
	counts := map[findingCount]int{}
	for _, f := range findings {
		counts[findingCount{Type: f.Type, Severity: f.Severity}]++
	}
	for f, n := range counts {
		o.Findings = append(o.Findings, findingCount{f.Type, f.Severity, n})
	}
	slices.SortFunc(o.Findings, func(a, b findingCount) int {
		return cmp.Or(cmp.Compare(findingRank[b.Severity], findingRank[a.Severity]), cmp.Compare(b.Count, a.Count), cmp.Compare(a.Type, b.Type))
	})
	return o, nil
}

var findingRank = map[string]int{"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

func widen(first, last time.Time, f masking.Flow) (time.Time, time.Time) {
	if first.IsZero() || f.StartTime.Before(first) {
		first = f.StartTime
	}
	if f.LastSeen.After(last) {
		last = f.LastSeen
	}
	return first, last
}

type nameCount struct {
	Name   string `json:"name"`
	Count  int    `json:"count"`
	Failed int    `json:"failed,omitempty"` // lookups answered with an error
}

type hostReport struct {
	Host           string            `json:"host"`
	Flows          int               `json:"flows"`
	Bytes          int64             `json:"bytes"`
	FirstSeen      time.Time         `json:"first_seen"`
	LastSeen       time.Time         `json:"last_seen"`
	Threat         *masking.Threat   `json:"threat,omitempty"`
	FlaggedFlows   map[string]int    `json:"flagged_flows"`
	PeerCount      int               `json:"peer_count"`
	Peers          []tally           `json:"top_peers"`
	PortsContacted []tally           `json:"ports_contacted"` // the peer has the service port
	PortsServed    []tally           `json:"ports_served"`    // this host has the service port
	LookupCount    int               `json:"looked_up_count"`
	LookedUp       []nameCount       `json:"looked_up"`
	ResolvedFrom   []string          `json:"resolved_from"` // names that point to this address
	ServerNames    []nameCount       `json:"server_names"`  // from TLS and HTTP on its flows
	FindingCount   int               `json:"finding_count"`
	Findings       []masking.Finding `json:"findings"`
}

func (s *Server) handleMaskedHost(w http.ResponseWriter, r *http.Request) {
	req, ok := s.openMasked(w, r)
	if !ok {
		return
	}
	host := r.PathValue("host")
	if !ipToken.MatchString(host) {
		http.Error(w, "host must be an address token from an earlier result, such as ip-private-12928bea6ece. For names, search the events", http.StatusBadRequest)
		return
	}
	report, err := s.maskedHost(r, req, host)
	if err == nil && report.Flows == 0 && len(report.ResolvedFrom) == 0 {
		http.Error(w, "this job has no evidence for that host. Tokens differ between jobs", http.StatusNotFound)
		return
	}
	s.respond(w, report, err)
}

func (s *Server) maskedHost(r *http.Request, req *maskedRequest, host string) (*hostReport, error) {
	h := &hostReport{Host: host, FlaggedFlows: map[string]int{}, ResolvedFrom: []string{}, Findings: []masking.Finding{}}
	peers, contacted, served := tallies{}, tallies{}, tallies{}
	isClient := map[string]bool{} // this host's flows, and whether it looks like the client

	err := s.store.ScanFlows(r.Context(), req.jobID, 0, func(f models.EnrichedFlow) bool {
		defer req.mask.Forget()
		flow := req.mask.Flow(f)
		peer, ownPort, peerPort, threat := flow.IPB, flow.PortA, flow.PortB, flow.ThreatA
		if flow.IPA != host {
			peer, ownPort, peerPort, threat = flow.IPA, flow.PortB, flow.PortA, flow.ThreatB
		}
		if flow.IPA != host && flow.IPB != host {
			return true
		}
		h.Flows++
		h.Bytes += flow.ByteCount
		h.FirstSeen, h.LastSeen = widen(h.FirstSeen, h.LastSeen, flow)
		if threat != nil {
			h.Threat = threat
		}
		for _, reason := range flow.ThreatReasons {
			h.FlaggedFlows[reason]++
		}
		peers.add(peer, flow.ByteCount)
		isClient[flow.FlowID] = ownPort >= peerPort
		if ownPort != 0 && peerPort != 0 {
			if ownPort >= peerPort {
				contacted.add(servicePort(flow), flow.ByteCount)
			} else {
				served.add(servicePort(flow), flow.ByteCount)
			}
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	h.PeerCount, h.Peers, h.PortsContacted, h.PortsServed = len(peers), peers.top(), contacted.top(), served.top()

	lookups, servers := map[string]*nameCount{}, map[string]*nameCount{}
	entry := func(m map[string]*nameCount, name string) *nameCount {
		if m[name] == nil {
			m[name] = &nameCount{Name: name}
		}
		return m[name]
	}
	err = s.scanMaskedEvents(r, req, []string{"dns", "tls", "http"}, 0, func(e maskedEvent) bool {
		client, onFlow := isClient[e.flowID]
		dns, isDNS := e.record.(masking.DNSEvent)
		if !isDNS {
			if onFlow && e.names[0] != "" {
				entry(servers, e.names[0]).Count++
			}
			return true
		}
		for _, a := range dns.Answers {
			if a.Data == host && len(h.ResolvedFrom) < maskedDetailItems && !slices.Contains(h.ResolvedFrom, a.Name) {
				h.ResolvedFrom = append(h.ResolvedFrom, a.Name)
			}
		}
		if client {
			for _, q := range dns.Questions {
				switch {
				case !dns.IsResponse:
					entry(lookups, q.Name).Count++
				case dns.RCode != "NOERROR" && dns.RCode != "No Error":
					entry(lookups, q.Name).Failed++
				}
			}
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	h.LookupCount, h.LookedUp, h.ServerNames = len(lookups), topNames(lookups), topNames(servers)

	findings, _, err := s.latestFindings(req.jobID)
	for _, f := range findings {
		masked := req.mask.Finding(f)
		if _, onFlow := isClient[masked.FlowID]; !onFlow && masked.IPA != host && masked.IPB != host {
			continue
		}
		h.FindingCount++
		if len(h.Findings) < maskedDetailItems {
			h.Findings = append(h.Findings, masked)
		}
	}
	return h, err
}

func topNames(names map[string]*nameCount) []nameCount {
	all := make([]nameCount, 0, len(names))
	for _, n := range names {
		all = append(all, *n)
	}
	slices.SortFunc(all, func(a, b nameCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(b.Failed, a.Failed), cmp.Compare(a.Name, b.Name))
	})
	return all[:min(len(all), maskedDetailItems)]
}

// flowDetail holds one flow and up to maskedDetailItems of each kind of evidence
// for it. EventCounts has the full numbers.
type flowDetail struct {
	Flow         masking.Flow          `json:"flow"`
	EventCounts  models.EvidenceCounts `json:"event_counts"`
	DNS          []masking.DNSEvent    `json:"dns,omitempty"`
	TLS          []masking.TLSEvent    `json:"tls,omitempty"`
	HTTP         []masking.HTTPEvent   `json:"http,omitempty"`
	ICMP         []masking.ICMPEvent   `json:"icmp,omitempty"`
	FindingCount int                   `json:"finding_count"`
	Findings     []masking.Finding     `json:"findings"`
}

func (s *Server) handleMaskedFlow(w http.ResponseWriter, r *http.Request) {
	req, ok := s.openMasked(w, r)
	if !ok {
		return
	}
	id := r.PathValue("flow")
	if !flowToken.MatchString(id) {
		http.Error(w, "flow must be a token from an earlier result, such as flow-5d41402abc4b", http.StatusBadRequest)
		return
	}
	d, err := s.maskedFlow(r, req, id)
	if err == nil && d == nil {
		http.Error(w, "this job has no such flow. Tokens differ between jobs", http.StatusNotFound)
		return
	}
	s.respond(w, d, err)
}

func (s *Server) maskedFlow(r *http.Request, req *maskedRequest, id string) (*flowDetail, error) {
	var d *flowDetail
	err := s.store.ScanFlows(r.Context(), req.jobID, 0, func(f models.EnrichedFlow) bool {
		defer req.mask.Forget()
		if flow := req.mask.Flow(f); flow.FlowID == id {
			d = &flowDetail{Flow: flow, Findings: []masking.Finding{}}
		}
		return d == nil
	})
	if err != nil || d == nil {
		return nil, err
	}
	d.EventCounts.Flows = 1

	err = s.scanMaskedEvents(r, req, []string{"dns", "tls", "http", "icmp"}, 0, func(e maskedEvent) bool {
		if e.flowID != id {
			return true
		}
		switch record := e.record.(type) {
		case masking.DNSEvent:
			keep(&d.DNS, record, &d.EventCounts.DNS)
		case masking.TLSEvent:
			keep(&d.TLS, record, &d.EventCounts.TLS)
		case masking.HTTPEvent:
			keep(&d.HTTP, record, &d.EventCounts.HTTP)
		case masking.ICMPEvent:
			keep(&d.ICMP, record, &d.EventCounts.ICMP)
		}
		return true
	})
	if err != nil {
		return nil, err
	}

	findings, _, err := s.latestFindings(req.jobID)
	for _, f := range findings {
		if masked := req.mask.Finding(f); masked.FlowID == id {
			d.FindingCount++
			if len(d.Findings) < maskedDetailItems {
				d.Findings = append(d.Findings, masked)
			}
		}
	}
	return d, err
}

func keep[T any](list *[]T, record T, count *int64) {
	*count++
	if len(*list) < maskedDetailItems {
		*list = append(*list, record)
	}
}
