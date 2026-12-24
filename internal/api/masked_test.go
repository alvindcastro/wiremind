package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"wiremind/config"
	"wiremind/internal/masking"
	"wiremind/internal/models"
	"wiremind/internal/store"
)

func addr(s string) models.IPAddr { return models.IPAddr(net.ParseIP(s)) }

// The workstation 10.0.0.5 looks up two names, opens a TLS session to a known-bad
// address, and talks SMB to 10.0.0.1. Addresses are stored in sorted order, as the
// parser does.
func seedMaskedJob(t *testing.T) (*Server, *store.PostgresStore, *masking.Masker) {
	t.Helper()
	st := setupTestStore(t)
	start := time.Date(2024, 7, 30, 12, 0, 0, 0, time.UTC)
	flow := func(id, a string, ap uint16, b string, bp uint16, proto string, bytes int64, minute int) models.EnrichedFlow {
		return models.EnrichedFlow{FlowID: id, Flow: models.Flow{
			FlowID: id, SrcIP: addr(a), SrcPort: ap, DstIP: addr(b), DstPort: bp, Protocol: proto, ByteCount: bytes, PacketCount: 3,
			StartTime: start.Add(time.Duration(minute) * time.Minute), LastSeen: start.Add(time.Duration(minute+1) * time.Minute),
		}}
	}
	const dnsID, tlsID, smbID = "10.0.0.1:53-10.0.0.5:50000-UDP", "10.0.0.5:50001-93.184.216.34:443-TCP", "10.0.0.1:445-10.0.0.5:50002-TCP"
	tlsFlow := flow(tlsID, "10.0.0.5", 50001, "93.184.216.34", 443, "TCP", 9000, 1)
	tlsFlow.DstThreat = &models.ThreatContext{IsMalicious: true, ThreatScore: 90}
	if err := st.SaveJob(&models.Job{ID: "job-a", InputPath: "/pcaps/acme-breach.pcap", Status: models.JobCompleted, FlowCount: 3}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnrichedResult("job-a", models.EnrichedResult{
		Flows: []models.EnrichedFlow{
			flow(dnsID, "10.0.0.1", 53, "10.0.0.5", 50000, "UDP", 300, 0), tlsFlow,
			flow(smbID, "10.0.0.1", 445, "10.0.0.5", 50002, "TCP", 500, 2),
		},
		DNS: []models.EnrichedDNSEvent{
			{Event: models.DNSEvent{FlowID: dnsID, Questions: []models.DNSQuestion{{Name: "mail.secretcorp.com", Type: "A"}}}},
			{Event: models.DNSEvent{FlowID: dnsID, IsResponse: true, RCode: "NOERROR", Questions: []models.DNSQuestion{{Name: "mail.secretcorp.com", Type: "A"}},
				Answers: []models.DNSAnswer{{Name: "mail.secretcorp.com", Type: "A", Data: "93.184.216.34"}}}},
			{Event: models.DNSEvent{FlowID: dnsID, IsResponse: true, RCode: "NXDOMAIN", Questions: []models.DNSQuestion{{Name: "gone.other.org", Type: "A"}}}},
		},
		TLS:  []models.EnrichedTLSEvent{{Event: models.TLSEvent{FlowID: tlsID, SNI: "mail.secretcorp.com"}}},
		HTTP: []models.EnrichedHTTPEvent{{Event: models.HTTPEvent{FlowID: tlsID, Host: "www.secretcorp.com:8080", URL: "/users/alvin"}}},
		ICMP: []models.EnrichedICMPEvent{{Event: models.ICMPEvent{FlowID: "icmp", SrcIP: addr("10.0.0.5"), DstIP: addr("10.0.0.1"), TypeName: "EchoRequest"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAnalysisRun(&models.AnalysisRun{JobID: "job-a", RunID: "run", CreatedAt: start, Summary: "alvin opened mail.secretcorp.com", Findings: []models.Finding{
		{FindingID: "1", Agent: "LateralMovementAgent", Type: "FLOW_MALICIOUS_DESTINATION", Severity: "HIGH", FlowID: tlsID, SrcIP: "10.0.0.5", DestIP: "93.184.216.34", Description: "10.0.0.5 to 93.184.216.34"},
		{FindingID: "2", Agent: "DNSAgent", Type: "DNS_NXDOMAIN", Severity: "MEDIUM", FlowID: dnsID, Query: "gone.other.org"},
	}}); err != nil {
		t.Fatal(err)
	}
	key, err := st.MaskingKey()
	if err != nil {
		t.Fatal(err)
	}
	m, err := masking.New(key, "job-a")
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(&config.Config{}, nil, st, nil), st, m
}

func getMasked(server *Server, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	server.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/masked/"+path, nil))
	return w
}

func TestMaskedEndpointsNeverReturnEvidence(t *testing.T) {
	server, _, m := seedMaskedJob(t)
	host := m.Name("10.0.0.5")
	flow := m.Flow(models.EnrichedFlow{FlowID: "10.0.0.5:50001-93.184.216.34:443-TCP"}).FlowID
	for _, path := range []string{
		"jobs", "jobs/job-a/overview", "jobs/job-a/flows", "jobs/job-a/flows/" + flow, "jobs/job-a/hosts/" + host,
		"jobs/job-a/events?type=dns", "jobs/job-a/events?type=tls", "jobs/job-a/events?type=http", "jobs/job-a/events?type=icmp",
		"jobs/job-a/findings",
	} {
		w := getMasked(server, path)
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Errorf("%s: status %d %s", path, w.Code, w.Body)
			continue
		}
		for _, raw := range []string{"10.0.0.", "93.184", "secretcorp", "other.org", "gone", "alvin", "acme", ".pcap"} {
			if strings.Contains(w.Body.String(), raw) {
				t.Errorf("%s leaks %q: %s", path, raw, w.Body)
			}
		}
	}
}

func TestMaskedSearchAcceptsTokens(t *testing.T) {
	server, _, m := seedMaskedJob(t)
	bad, mail := m.Name("93.184.216.34"), m.Name("mail.secretcorp.com")
	dnsFlow := m.Flow(models.EnrichedFlow{FlowID: "10.0.0.1:53-10.0.0.5:50000-UDP"}).FlowID
	for query, want := range map[string]int{
		"flows":                                             3,
		"flows?host=" + m.Name("10.0.0.5"):                  3,
		"flows?host=" + bad:                                 1,
		"flows?port=445":                                    1,
		"flows?port=50001":                                  1,
		"flows?protocol=udp":                                1,
		"flows?flagged_only=true":                           1,
		"flows?flagged_only=true&port=445":                  0,
		"flows?host=ip-private-000000000000":                0,
		"events?type=dns":                                   3,
		"events?type=dns&name=" + mail:                      2,
		"events?type=dns&name=" + m.Name("other.org"):       1,
		"events?type=dns&name=" + bad:                       1, // the address in an answer
		"events?type=tls&name=" + m.Name("secretcorp.com"):  1, // a domain covers its hosts
		"events?type=http&name=" + m.Name("secretcorp.com"): 1, // with a port
		"events?type=dns&flow_id=" + dnsFlow:                3,
		"events?type=tls&flow_id=" + dnsFlow:                0,
		"events?type=icmp&name=" + m.Name("10.0.0.5"):       1,
		"findings":                   2,
		"findings?type=DNS_NXDOMAIN": 1,
	} {
		w := getMasked(server, "jobs/job-a/"+query)
		var page struct{ Items []json.RawMessage }
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || w.Code != http.StatusOK {
			t.Errorf("%s: status %d err=%v %s", query, w.Code, err, w.Body)
			continue
		}
		if len(page.Items) != want || page.Items == nil {
			t.Errorf("%s: expected %d items, got %d", query, want, len(page.Items))
		}
	}
}

// If a real value were accepted, a model could try addresses one by one and see
// which token comes back.
func TestMaskedSearchRefusesRealValues(t *testing.T) {
	server, _, _ := seedMaskedJob(t)
	for _, query := range []string{
		"flows?host=10.0.0.5", "flows?port=http", "flows?port=70000", "flows?cursor=x", "flows?limit=x",
		"events?type=dns&name=mail.secretcorp.com", "events?type=dns&flow_id=10.0.0.1:53-10.0.0.5:50000-UDP",
		"events", "events?type=smb", "hosts/10.0.0.5", "flows/10.0.0.1:53-10.0.0.5:50000-UDP",
	} {
		w := getMasked(server, "jobs/job-a/"+query)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d %s", query, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "10.0.0.5") || strings.Contains(w.Body.String(), "secretcorp") {
			t.Errorf("%s: the error repeats the value: %s", query, w.Body)
		}
	}
	for _, path := range []string{"jobs/missing/overview", "jobs/missing/flows", "jobs/job-a/hosts/ip-private-000000000000", "jobs/job-a/flows/flow-000000000000"} {
		if w := getMasked(server, path); w.Code != http.StatusNotFound {
			t.Errorf("%s: expected 404, got %d", path, w.Code)
		}
	}
	if w := getMasked(NewServer(&config.Config{}, nil, nil, nil), "jobs"); w.Code != http.StatusNotImplemented {
		t.Errorf("without a database: expected 501, got %d", w.Code)
	}
}

func TestMaskedPagesAreCompleteAndSmall(t *testing.T) {
	st := setupTestStore(t)
	if err := st.SaveJob(&models.Job{ID: "job-a"}); err != nil {
		t.Fatal(err)
	}
	var res models.EnrichedResult
	for i := range 260 {
		id := fmt.Sprintf("flow-%d", i)
		res.Flows = append(res.Flows, models.EnrichedFlow{FlowID: id, Flow: models.Flow{FlowID: id, SrcIP: addr("10.0.0.1"), DstIP: addr("10.0.0.2")}})
	}
	if err := st.SaveEnrichedResult("job-a", res); err != nil {
		t.Fatal(err)
	}
	server := NewServer(&config.Config{}, nil, st, nil)

	for _, limit := range []string{"", "7", "5000"} {
		seen, cursor := map[string]bool{}, ""
		for pages := 0; ; pages++ {
			w := getMasked(server, "jobs/job-a/flows?"+url.Values{"limit": {limit}, "cursor": {cursor}}.Encode())
			if w.Body.Len() > maxMaskedPageBytes+1024 {
				t.Fatalf("page is %d bytes", w.Body.Len())
			}
			var page struct {
				Items      []masking.Flow
				NextCursor string `json:"next_cursor"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
				t.Fatalf("%v: %s", err, w.Body)
			}
			if len(page.Items) == 0 || len(page.Items) > maxMaskedLimit || pages > 60 {
				t.Fatalf("limit %q page %d: %d items", limit, pages, len(page.Items))
			}
			for _, f := range page.Items {
				if seen[f.FlowID] {
					t.Fatalf("limit %q: %s returned twice", limit, f.FlowID)
				}
				seen[f.FlowID] = true
			}
			if cursor = page.NextCursor; cursor == "" {
				break
			}
		}
		if len(seen) != 260 {
			t.Errorf("limit %q: expected all 260 flows, got %d", limit, len(seen))
		}
	}
}

func TestMaskedOverviewAndHost(t *testing.T) {
	server, _, m := seedMaskedJob(t)
	workstation, dc, bad := m.Name("10.0.0.5"), m.Name("10.0.0.1"), m.Name("93.184.216.34")

	var o captureOverview
	getJSON(t, server, "/api/v1/masked/jobs/job-a/overview", &o)
	if o.Evidence != (models.EvidenceCounts{Flows: 3, DNS: 3, TLS: 1, HTTP: 1, ICMP: 1}) || o.HostCount != 3 ||
		o.FirstSeen.Minute() != 0 || o.LastSeen.Minute() != 3 {
		t.Errorf("unexpected overview: %+v", o)
	}
	if len(o.TopHosts) != 3 || o.TopHosts[0] != (tally{Name: workstation, Flows: 3, Bytes: 9800}) {
		t.Errorf("expected the workstation first, got %+v", o.TopHosts)
	}
	if want := []tally{{"443/TCP", 1, 9000}, {"445/TCP", 1, 500}, {"53/UDP", 1, 300}}; !reflect.DeepEqual(o.TopPorts, want) {
		t.Errorf("expected service ports %+v, got %+v", want, o.TopPorts)
	}
	if !reflect.DeepEqual(o.FlaggedFlows, map[string]int{"ip_b": 1}) {
		t.Errorf("unexpected flagged flows: %+v", o.FlaggedFlows)
	}
	if !o.Analyzed || len(o.Findings) != 2 || o.Findings[0] != (findingCount{Type: "FLOW_MALICIOUS_DESTINATION", Severity: "HIGH", Count: 1}) {
		t.Errorf("expected the most severe finding first, got %+v", o.Findings)
	}

	var h hostReport
	getJSON(t, server, "/api/v1/masked/jobs/job-a/hosts/"+workstation, &h)
	if h.Flows != 3 || h.Bytes != 9800 || h.PeerCount != 2 || h.Peers[0].Name != bad || h.Peers[1].Name != dc {
		t.Errorf("unexpected host totals: %+v", h)
	}
	if len(h.PortsContacted) != 3 || len(h.PortsServed) != 0 {
		t.Errorf("the workstation is a client only: contacted %+v served %+v", h.PortsContacted, h.PortsServed)
	}
	mail := m.Name("mail.secretcorp.com")
	if want := []nameCount{{Name: mail, Count: 1}, {Name: m.Name("gone.other.org"), Failed: 1}}; !reflect.DeepEqual(h.LookedUp, want) {
		t.Errorf("expected lookups %+v, got %+v", want, h.LookedUp)
	}
	if h.FindingCount != 2 || len(h.Findings) != 2 {
		t.Errorf("expected both findings, got %+v", h.Findings)
	}

	h = hostReport{}
	getJSON(t, server, "/api/v1/masked/jobs/job-a/hosts/"+bad, &h)
	if !reflect.DeepEqual(h.ResolvedFrom, []string{mail}) || len(h.PortsServed) != 1 || h.Threat == nil || !h.Threat.Malicious {
		t.Errorf("unexpected report for the bad address: %+v", h)
	}
	if len(h.ServerNames) != 2 || len(h.LookedUp) != 0 || h.FindingCount != 1 {
		t.Errorf("unexpected names or findings: %+v", h)
	}

	var d flowDetail
	getJSON(t, server, "/api/v1/masked/jobs/job-a/flows/"+m.Flow(models.EnrichedFlow{FlowID: "10.0.0.5:50001-93.184.216.34:443-TCP"}).FlowID, &d)
	if d.Flow.IPB != bad || len(d.TLS) != 1 || len(d.HTTP) != 1 || len(d.DNS) != 0 || len(d.Findings) != 1 || d.EventCounts.TLS != 1 {
		t.Errorf("unexpected flow detail: %+v", d)
	}
}

func TestMaskedFindingsSayWhenNobodyAnalyzed(t *testing.T) {
	st := setupTestStore(t)
	if err := st.SaveJob(&models.Job{ID: "job-a"}); err != nil {
		t.Fatal(err)
	}
	server := NewServer(&config.Config{}, nil, st, nil)
	if body := getMasked(server, "jobs/job-a/findings").Body.String(); !strings.Contains(body, `"analyzed":false`) || !strings.Contains(body, `"items":[]`) {
		t.Errorf("unexpected body %s", body)
	}
	if body := getMasked(server, "jobs/job-a/overview").Body.String(); !strings.Contains(body, `"analyzed":false`) {
		t.Errorf("unexpected body %s", body)
	}
}
