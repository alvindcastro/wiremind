package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// An AI client runs commands without a terminal. The refusal comes before the
// command opens a config file or a database.
func TestUnmaskNeedsATerminal(t *testing.T) {
	cmd := exec.Command(os.Args[0])
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "WIREMIND_TEST_ARGS=unmask --job job-a ip-private-12928bea6ece")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "terminal") {
		t.Fatalf("expected a refusal that mentions the terminal, got err=%v: %s", err, out)
	}
	if strings.Contains(string(out), "config") {
		t.Errorf("the check must come first: %s", out)
	}
}

// Captured text can hold escape sequences that rewrite the terminal.
func TestUnmaskedTextIsSafeToPrint(t *testing.T) {
	for in, want := range map[string]string{
		"mail.example.com": "mail.example.com",
		"/a?b=ü c":         "/a?b=ü c",
		"\x1b[2Jevil":      `"\x1b[2Jevil"`,
		"a\nb":             `"a\nb"`,
		"a\u202eb":         `"a\u202eb"`,
	} {
		if got := printable(in); got != want {
			t.Errorf("%q: expected %s, got %s", in, want, got)
		}
	}
}

func TestPastedTokensAreCleaned(t *testing.T) {
	got := cleanTokens([]string{"`ip-private-12928bea6ece`,", "(flow-5d41402abc4b).", "host-9bb406755b1c.domain-af8e3742d745.com", "ip-private-12928bea6ece", "..."})
	want := "ip-private-12928bea6ece flow-5d41402abc4b host-9bb406755b1c.domain-af8e3742d745.com"
	if strings.Join(got, " ") != want {
		t.Errorf("expected %s, got %v", want, got)
	}
}
