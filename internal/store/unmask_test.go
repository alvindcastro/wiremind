package store

import (
	"context"
	"net"
	"reflect"
	"testing"

	"wiremind/internal/masking"
	"wiremind/internal/models"
)

func TestTokensCanBeLookedUpAndEachLookupIsRecorded(t *testing.T) {
	st := setupTestDB(t)
	const flowID = "10.0.0.5:50001-93.184.216.34:443-TCP"
	ip := func(s string) models.IPAddr { return models.IPAddr(net.ParseIP(s)) }
	for _, job := range []string{"job-a", "job-b"} {
		if err := st.SaveJob(&models.Job{ID: job}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveEnrichedResult("job-a", models.EnrichedResult{
		Flows: []models.EnrichedFlow{{FlowID: flowID, Flow: models.Flow{FlowID: flowID, SrcIP: ip("10.0.0.5"), DstIP: ip("93.184.216.34")}}},
		DNS: []models.EnrichedDNSEvent{{Event: models.DNSEvent{
			Questions: []models.DNSQuestion{{Name: "mail.example.com"}}, Answers: []models.DNSAnswer{{Name: "mail.example.com", Type: "A", Data: "10.9.9.9"}},
		}}},
		TLS:  []models.EnrichedTLSEvent{{Event: models.TLSEvent{SNI: "tls.example.org"}}},
		HTTP: []models.EnrichedHTTPEvent{{Event: models.HTTPEvent{URL: "/a?b=c", UserAgent: "agent/1", Host: "web.example.net:8080"}}},
		ICMP: []models.EnrichedICMPEvent{{Event: models.ICMPEvent{SrcIP: ip("10.0.0.77")}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAnalysisRun(&models.AnalysisRun{JobID: "job-a", RunID: "r", Findings: []models.Finding{{Query: "only.finding.com"}}}); err != nil {
		t.Fatal(err)
	}

	key, err := st.MaskingKey()
	if err != nil {
		t.Fatal(err)
	}
	m, _ := masking.New(key, "job-a")
	want := map[string]string{
		m.Name("10.0.0.5"): "10.0.0.5", m.Name("mail.example.com"): "mail.example.com", m.Name("example.com"): "example.com",
		m.Name("10.9.9.9"): "10.9.9.9", m.Name("tls.example.org"): "tls.example.org", m.Host("web.example.net:8080"): "web.example.net:8080",
		m.Name("10.0.0.77"): "10.0.0.77", m.Name("only.finding.com"): "only.finding.com",
		m.Flow(models.EnrichedFlow{FlowID: flowID}).FlowID: flowID,
	}
	http := m.HTTP(models.EnrichedHTTPEvent{Event: models.HTTPEvent{URL: "/a?b=c", UserAgent: "agent/1"}})
	want[http.URL], want[http.UserAgentID] = "/a?b=c", "agent/1"

	const unknown = "ip-private-000000000000"
	tokens := []string{unknown, "10.0.0.5"} // a real value is not a token
	for token := range want {
		tokens = append(tokens, token)
	}
	got, err := st.LookUpTokens(context.Background(), "job-a", tokens, "")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("expected %v\ngot %v", want, got)
	}

	other, err := st.LookUpTokens(context.Background(), "job-b", []string{m.Name("10.0.0.5")}, "")
	if err != nil || len(other) != 0 {
		t.Errorf("a token must not resolve in another job, got %v err=%v", other, err)
	}
	if _, err := st.LookUpTokens(context.Background(), "missing", []string{unknown}, ""); err == nil {
		t.Error("an unknown job must be an error")
	}

	var records []models.TokenLookup
	if err := st.db.Order("id").Find(&records).Error; err != nil {
		t.Fatal(err)
	}
	if len(records) != len(tokens)+1 || records[0].JobID != "job-a" || records[0].Token != unknown || records[0].CreatedAt.IsZero() {
		t.Fatalf("expected one record per requested token, got %+v", records)
	}
}

// Nothing may be shown when the lookup could not be recorded.
func TestLookupFailsWhenItCannotBeRecorded(t *testing.T) {
	st := setupTestDB(t)
	if err := st.SaveJob(&models.Job{ID: "job-a"}); err != nil {
		t.Fatal(err)
	}
	if err := st.db.Migrator().DropTable(&models.TokenLookup{}); err != nil {
		t.Fatal(err)
	}
	if got, err := st.LookUpTokens(context.Background(), "job-a", []string{"ip-private-000000000000"}, ""); err == nil {
		t.Errorf("expected an error, got %v", got)
	}
}
