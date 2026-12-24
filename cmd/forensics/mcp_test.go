package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestMain lets the test binary act as the real command, so the test below sees the
// same stdout an MCP client would.
func TestMain(m *testing.M) {
	if args := os.Getenv("WIREMIND_TEST_ARGS"); args != "" {
		os.Args = append(os.Args[:1], strings.Fields(args)...)
		main()
		return
	}
	os.Exit(m.Run())
}

// Stdout carries the MCP messages. One stray log line there breaks the client.
func TestMCPKeepsStdoutForMessages(t *testing.T) {
	cmd := exec.Command(os.Args[0])
	cmd.Dir = t.TempDir() // clients start it anywhere, so it must not need config files
	cmd.Env = append(os.Environ(), "WIREMIND_TEST_ARGS=mcp --api-url http://127.0.0.1:1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
	defer timer.Stop()

	lines := bufio.NewScanner(stdout)
	lines.Buffer(nil, 1<<20)
	ask := func(message string) (reply struct {
		ID     int
		Result struct {
			Tools   []json.RawMessage
			IsError bool
		}
	}) {
		t.Helper()
		io.WriteString(stdin, message+"\n")
		if !lines.Scan() {
			t.Fatalf("no reply; stderr: %s", stderr.String())
		}
		if err := json.Unmarshal(lines.Bytes(), &reply); err != nil {
			t.Fatalf("stdout has something other than a message: %q", lines.Text())
		}
		return reply
	}

	ask(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	io.WriteString(stdin, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	if got := ask(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`); got.ID != 2 || len(got.Result.Tools) != 7 {
		t.Errorf("expected 7 tools, got %+v", got)
	}
	if got := ask(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_jobs","arguments":{}}}`); !got.Result.IsError {
		t.Error("expected an error result while the API is down")
	}

	stdin.Close()
	for lines.Scan() {
		if !json.Valid(lines.Bytes()) {
			t.Errorf("stdout has something other than a message: %q", lines.Text())
		}
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("the server must stop cleanly when the client leaves: %v; stderr: %s", err, stderr.String())
	}
}
