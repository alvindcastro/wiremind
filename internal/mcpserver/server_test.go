package mcpserver

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"wiremind/config"
	"wiremind/internal/api"
	"wiremind/internal/apikey"
	"wiremind/internal/models"
	"wiremind/internal/store"
)

func connect(t *testing.T, apiURL string, key ...string) *mcp.ClientSession {
	t.Helper()
	server, err := New(apiURL, strings.Join(key, ""))
	if err != nil {
		t.Fatal(err)
	}
	clientSide, serverSide := mcp.NewInMemoryTransports()
	if _, err := server.Connect(t.Context(), serverSide, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(t.Context(), clientSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func call(t *testing.T, session *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	if len(res.Content) != 1 || res.StructuredContent != nil {
		t.Fatalf("%s: the result must be sent once, got %d parts and structured=%v", tool, len(res.Content), res.StructuredContent != nil)
	}
	return res.Content[0].(*mcp.TextContent).Text, res.IsError
}

// An investigation through the real API: every step uses only what the step before
// it returned.
func TestInvestigationUsesOnlyTokens(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewTestStore(db)
	const id = "10.0.0.5:50001-93.184.216.34:443-TCP"
	if err := st.SaveJob(&models.Job{ID: "job-a", InputPath: "/pcaps/acme.pcap", Status: models.JobCompleted}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnrichedResult("job-a", models.EnrichedResult{
		Flows: []models.EnrichedFlow{{FlowID: id, DstThreat: &models.ThreatContext{IsMalicious: true}, Flow: models.Flow{
			FlowID: id, SrcIP: models.IPAddr(net.ParseIP("10.0.0.5")), SrcPort: 50001,
			DstIP: models.IPAddr(net.ParseIP("93.184.216.34")), DstPort: 443, Protocol: "TCP",
		}}},
		TLS: []models.EnrichedTLSEvent{{Event: models.TLSEvent{FlowID: id, SNI: "mail.secretcorp.com"}}},
	}); err != nil {
		t.Fatal(err)
	}
	key, err := st.CreateAPIKey("ai", []apikey.Permission{apikey.Masked}, nil)
	if err != nil {
		t.Fatal(err)
	}
	apiServer := httptest.NewServer(api.NewServer(&config.Config{APIKeysRequired: true}, nil, st, nil).Handler())
	defer apiServer.Close()
	if text, failed := call(t, connect(t, apiServer.URL), "list_jobs", nil); !failed || !strings.Contains(text, "WIREMIND_API_KEY") {
		t.Errorf("without a key: expected advice to set one, got %q", text)
	}
	session := connect(t, apiServer.URL+"/", key)

	step := func(tool string, args map[string]any, out any) {
		t.Helper()
		text, failed := call(t, session, tool, args)
		if failed {
			t.Fatalf("%s failed: %s", tool, text)
		}
		for _, raw := range []string{"10.0.0.5", "93.184", "secretcorp", "acme"} {
			if strings.Contains(text, raw) {
				t.Errorf("%s leaks %q: %s", tool, raw, text)
			}
		}
		if err := json.Unmarshal([]byte(text), out); err != nil {
			t.Fatalf("%s: %v: %s", tool, err, text)
		}
	}

	var jobs struct{ Items []struct{ ID string } }
	step("list_jobs", nil, &jobs)
	job := jobs.Items[0].ID

	var overview struct {
		FlaggedFlows map[string]int `json:"flagged_flows"`
	}
	step("capture_overview", map[string]any{"job_id": job}, &overview)
	if overview.FlaggedFlows["ip_b"] != 1 {
		t.Fatalf("unexpected overview %+v", overview)
	}

	var flows struct {
		Items []struct {
			FlowID string `json:"flow_id"`
			IPB    string `json:"ip_b"`
		}
	}
	step("search_flows", map[string]any{"job_id": job, "flagged_only": true, "port": 443, "protocol": "TCP", "limit": 5}, &flows)
	bad := flows.Items[0]

	var host struct {
		ServerNames []struct{ Name string } `json:"server_names"`
	}
	step("investigate_host", map[string]any{"job_id": job, "host": bad.IPB}, &host)

	var events struct{ Items []json.RawMessage }
	step("search_events", map[string]any{"job_id": job, "type": "tls", "name": host.ServerNames[0].Name, "flow_id": bad.FlowID}, &events)
	if len(events.Items) != 1 {
		t.Errorf("expected the TLS event, got %d", len(events.Items))
	}

	var detail struct{ TLS []json.RawMessage }
	step("get_flow", map[string]any{"job_id": job, "flow_id": bad.FlowID}, &detail)
	if len(detail.TLS) != 1 {
		t.Errorf("expected the TLS event on the flow, got %d", len(detail.TLS))
	}

	var findings struct{ Analyzed bool }
	step("get_findings", map[string]any{"job_id": job}, &findings)

	text, failed := call(t, session, "search_flows", map[string]any{"job_id": job, "host": "10.0.0.5"})
	if !failed || !strings.Contains(text, "token") {
		t.Errorf("a real address must be refused with a reason, got %q", text)
	}
}

func TestToolsAreReadOnlyAndCannotUnmask(t *testing.T) {
	session := connect(t, "http://127.0.0.1:1")
	res, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
		if a := tool.Annotations; a == nil || !a.ReadOnlyHint || a.DestructiveHint == nil || *a.DestructiveHint || a.OpenWorldHint == nil || *a.OpenWorldHint {
			t.Errorf("%s is not marked read-only", tool.Name)
		}
		if tool.Description == "" {
			t.Errorf("%s has no description", tool.Name)
		}
	}
	slices.Sort(names)
	want := []string{"capture_overview", "get_findings", "get_flow", "investigate_host", "list_jobs", "search_events", "search_flows"}
	if !slices.Equal(names, want) {
		t.Errorf("expected tools %v, got %v", want, names)
	}
	if !strings.Contains(session.InitializeResult().Instructions, "token") {
		t.Error("the instructions must explain tokens")
	}
}

// The raw evidence is one path away on the same API, so no argument may move a
// request out of /api/v1/masked/.
func TestArgumentsCannotReachRawEvidence(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, r.Method+" "+r.URL.EscapedPath())
		http.Redirect(w, r, "/api/v1/flows", http.StatusTemporaryRedirect)
	}))
	defer fake.Close()
	session := connect(t, fake.URL)

	for _, evil := range []string{"..", ".", "../flows", "../../../flows", "%2e%2e", "a?x=1#", "a/../../../flows", `..\..`, ""} {
		for tool, args := range map[string]map[string]any{
			"capture_overview": {"job_id": evil}, "search_flows": {"job_id": evil, "protocol": "x&job_id=../.."},
			"get_flow": {"job_id": evil, "flow_id": evil}, "investigate_host": {"job_id": "job-a", "host": evil},
			"get_findings": {"job_id": evil}, "search_events": {"job_id": evil, "type": evil},
		} {
			if text, failed := call(t, session, tool, args); !failed {
				t.Errorf("%s with %q must fail, got %s", tool, evil, text)
			}
		}
	}
	if len(paths) != 0 {
		t.Errorf("invalid IDs must be refused before a request is sent, got %v", paths)
	}

	// Valid IDs do reach the API, but a redirect is not followed and a filter cannot
	// add parameters or change the path.
	call(t, session, "capture_overview", map[string]any{"job_id": "job-a"})
	call(t, session, "search_flows", map[string]any{"job_id": "job-a", "protocol": "x&job_id=b#/../../../flows"})
	call(t, session, "search_events", map[string]any{"job_id": "job-a", "type": "../../../dns"})
	if len(paths) != 3 {
		t.Fatalf("expected 3 requests, got %v", paths)
	}
	for _, path := range paths {
		if !strings.HasPrefix(path, "GET /api/v1/masked/") || strings.Contains(path, "/../") || strings.HasSuffix(path, "/..") {
			t.Errorf("request left the masked endpoints: %s", path)
		}
	}
}

func TestErrorsTellThePersonWhatToDo(t *testing.T) {
	text, failed := call(t, connect(t, "http://127.0.0.1:1"), "list_jobs", nil)
	if !failed || !strings.Contains(text, "forensics serve") {
		t.Errorf("expected advice to start the API, got %q", text)
	}
	old := httptest.NewServer(http.NotFoundHandler())
	defer old.Close()
	text, failed = call(t, connect(t, old.URL), "list_jobs", nil)
	if !failed || !strings.Contains(text, "404") {
		t.Errorf("expected the status, got %q", text)
	}
	for _, bad := range []string{"", "localhost:8765", "ftp://localhost", "http://"} {
		if _, err := New(bad, ""); err == nil {
			t.Errorf("%q must be rejected as an API address", bad)
		}
	}
}
