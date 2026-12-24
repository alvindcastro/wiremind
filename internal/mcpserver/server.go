// Package mcpserver lets an MCP client such as Claude Code query Wiremind.
//
// It is a thin client of the API's masked endpoints. It never sees raw evidence or
// the masking key, so it has nothing to leak.
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	maskedPath       = "/api/v1/masked"
	maxResponseBytes = 1 << 20
	requestTimeout   = 2 * time.Minute // a large job is read in full
)

const instructions = `Wiremind holds evidence from network captures: flows, DNS, TLS, HTTP and ICMP events, and findings from its own detection rules. These tools only read it.

Start with list_jobs, then capture_overview. Use investigate_host, search_flows, search_events and get_flow to follow a lead.

Addresses, names, URLs and flow IDs are replaced by tokens, such as ip-private-12928bea6ece or host-9bb406755b1c.domain-af8e3742d745.com.
- A token means the same thing everywhere in one job, and something else in another job.
- Pass tokens back exactly as you received them. Real addresses and names are refused.
- You cannot turn a token into its real value. Quote the token. The person you work with can look it up in their own terminal with: forensics unmask --job <job_id> <token>
- Two hosts with the same domain token belong to the same domain.

Reading the results:
- ip_a and ip_b are the two ends of a flow, sorted by address. Nothing says which end opened the connection. The end with the lower port is probably the server.
- Times are in UTC. Sizes are in bytes.
- "analyzed": false means the detection rules have not run on that job. It does not mean the capture is clean.
- When next_cursor is present there is more. Pass it as cursor, with the same filters, to continue.`

type jobsArgs struct {
	Limit int `json:"limit,omitempty" jsonschema:"number of jobs, 25 if left out and at most 100"`
}

type jobArgs struct {
	JobID string `json:"job_id" jsonschema:"job ID from list_jobs"`
}

type pageArgs struct {
	Limit  int    `json:"limit,omitempty" jsonschema:"records per page, 25 if left out and at most 100"`
	Cursor string `json:"cursor,omitempty" jsonschema:"next_cursor from the previous page"`
}

type flowsArgs struct {
	jobArgs
	Host        string `json:"host,omitempty" jsonschema:"address token of either end, such as ip-private-12928bea6ece"`
	Port        int    `json:"port,omitempty" jsonschema:"port of either end"`
	Protocol    string `json:"protocol,omitempty" jsonschema:"transport protocol, such as TCP or UDP"`
	FlaggedOnly bool   `json:"flagged_only,omitempty" jsonschema:"only flows with a known-bad address or domain, or beacon timing"`
	pageArgs
}

type eventsArgs struct {
	jobArgs
	Type   string `json:"type" jsonschema:"dns, tls, http, or icmp"`
	Name   string `json:"name,omitempty" jsonschema:"name or address token that appears in the event. A domain token also matches the hosts under it"`
	FlowID string `json:"flow_id,omitempty" jsonschema:"flow token"`
	pageArgs
}

type findingsArgs struct {
	jobArgs
	Type string `json:"type,omitempty" jsonschema:"finding type, such as DNS_NXDOMAIN"`
	pageArgs
}

type hostArgs struct {
	jobArgs
	Host string `json:"host" jsonschema:"address token, such as ip-private-12928bea6ece"`
}

type flowArgs struct {
	jobArgs
	FlowID string `json:"flow_id" jsonschema:"flow token, such as flow-5d41402abc4b"`
}

// New returns an MCP server that reads from the Wiremind API at apiURL. The key may be
// empty while the API does not require one.
func New(apiURL, apiKey string) (*mcp.Server, error) {
	u, err := url.Parse(apiURL)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("the API address must look like http://127.0.0.1:8765")
	}
	c := &client{
		base: strings.TrimRight(apiURL, "/"),
		key:  apiKey,
		http: &http.Client{
			Timeout: requestTimeout,
			// A redirect could lead to an endpoint with raw evidence.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}

	server := mcp.NewServer(&mcp.Implementation{Name: "wiremind", Title: "Wiremind", Version: "1.0.0"}, &mcp.ServerOptions{
		Instructions: instructions,
		Capabilities: &mcp.ServerCapabilities{}, // tools are added below; nothing else is offered
	})

	addTool(server, "list_jobs", "List captures",
		"List processed captures, newest first, with status and packet and flow counts. File names are left out.",
		func(ctx context.Context, a jobsArgs) (string, error) {
			return c.get(ctx, query{}.number("limit", a.Limit), "jobs")
		})
	addTool(server, "capture_overview", "Summarize a capture",
		"Summarize one capture: time range, evidence counts, protocols, busiest hosts and service ports, flagged flows, and findings by type.",
		func(ctx context.Context, a jobArgs) (string, error) {
			return c.get(ctx, nil, "jobs", a.JobID, "overview")
		})
	addTool(server, "search_flows", "Search flows",
		"Search the network flows of one capture. All filters are optional and combine.",
		func(ctx context.Context, a flowsArgs) (string, error) {
			q := query{}.text("host", a.Host).number("port", a.Port).text("protocol", a.Protocol).page(a.pageArgs)
			if a.FlaggedOnly {
				q.text("flagged_only", "true")
			}
			return c.get(ctx, q, "jobs", a.JobID, "flows")
		})
	addTool(server, "search_events", "Search protocol events",
		"Search the DNS, TLS, HTTP, or ICMP events of one capture, by name, address, or flow.",
		func(ctx context.Context, a eventsArgs) (string, error) {
			q := query{}.text("type", a.Type).text("name", a.Name).text("flow_id", a.FlowID).page(a.pageArgs)
			return c.get(ctx, q, "jobs", a.JobID, "events")
		})
	addTool(server, "get_flow", "Show one flow",
		"Show one flow with its DNS, TLS, HTTP, and ICMP events and the findings about it.",
		func(ctx context.Context, a flowArgs) (string, error) {
			return c.get(ctx, nil, "jobs", a.JobID, "flows", a.FlowID)
		})
	addTool(server, "investigate_host", "Investigate a host",
		"Summarize one address: traffic, peers, ports it contacted or served, names it looked up, names that point to it, and findings.",
		func(ctx context.Context, a hostArgs) (string, error) {
			return c.get(ctx, nil, "jobs", a.JobID, "hosts", a.Host)
		})
	addTool(server, "get_findings", "List findings",
		"List what Wiremind's detection rules found in one capture, with severity, confidence, and ATT&CK techniques.",
		func(ctx context.Context, a findingsArgs) (string, error) {
			return c.get(ctx, query{}.text("type", a.Type).page(a.pageArgs), "jobs", a.JobID, "findings")
		})
	return server, nil
}

func addTool[In any](server *mcp.Server, name, title, description string, run func(context.Context, In) (string, error)) {
	no := false
	mcp.AddTool(server, &mcp.Tool{
		Name: name, Title: title, Description: description,
		Annotations: &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, DestructiveHint: &no, OpenWorldHint: &no},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		text, err := run(ctx, in)
		if err != nil {
			return nil, nil, err
		}
		// Text only. Structured output would send every result twice.
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
	})
}

// query holds the parameters that were given.
type query url.Values

func (q query) text(name, value string) query {
	if value != "" {
		url.Values(q).Set(name, value)
	}
	return q
}

func (q query) number(name string, value int) query {
	if value != 0 {
		url.Values(q).Set(name, strconv.Itoa(value))
	}
	return q
}

func (q query) page(p pageArgs) query {
	return q.number("limit", p.Limit).text("cursor", p.Cursor)
}

type client struct {
	base string
	key  string
	http *http.Client
}

// get reads one masked endpoint. Path segments come from the model, so each one
// must stay a single segment below maskedPath.
func (c *client) get(ctx context.Context, q query, segments ...string) (string, error) {
	path := maskedPath
	for _, segment := range segments {
		if strings.Trim(segment, ".") == "" || strings.ContainsAny(segment, `/\%?#`) {
			return "", errors.New("that is not a valid ID. Use one from an earlier result")
		}
		path += "/" + url.PathEscape(segment)
	}
	target := c.base + path
	if len(q) > 0 {
		target += "?" + url.Values(q).Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	if c.key != "" {
		req.Header.Set("Authorization", "Bearer "+c.key)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("the Wiremind API at %s did not answer. Start it with \"docker compose up -d\" or \"forensics serve\"", c.base)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return "", fmt.Errorf("the Wiremind API stopped answering: %w", err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", fmt.Errorf("the Wiremind API refused the key (%d). Ask the person you work with to set WIREMIND_API_KEY for this MCP server to a working key that allows \"masked\"", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		message := strings.TrimSpace(string(body[:min(len(body), 300)]))
		return "", fmt.Errorf("the Wiremind API answered %d: %s", resp.StatusCode, message)
	}
	if len(body) > maxResponseBytes {
		return "", errors.New("the result is too large. Use a smaller limit")
	}
	return strings.TrimSpace(string(body)), nil
}
