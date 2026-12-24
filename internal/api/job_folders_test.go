package api

import (
	"net/http"
	"strings"
	"testing"

	"wiremind/config"
)

func TestSubmitJobRefusesOtherFolders(t *testing.T) {
	q := &MockQueue{}
	st := setupTestStore(t)
	server := NewServer(&config.Config{OutputDir: "./output"}, nil, st, q)

	for _, body := range []string{
		`{"input_path":"/etc/passwd"}`,
		`{"input_path":"data/../../secret.pcap"}`,
		`{"input_path":"data/a.pcap","output_path":"/root/config"}`,
	} {
		w := call(server, "POST", "/api/v1/jobs", "", body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "outside the folders") {
			t.Errorf("%s: got %d %s", body, w.Code, w.Body)
		}
	}
	jobs, err := st.GetJobs(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(q.Published) != 0 || len(jobs) != 0 {
		t.Errorf("refused jobs were kept: %d queued, %d stored", len(q.Published), len(jobs))
	}

	if w := call(server, "POST", "/api/v1/jobs", "", `{"input_path":"data/a.pcap","output_path":"output/case-1"}`); w.Code != http.StatusOK {
		t.Errorf("allowed job: got %d %s", w.Code, w.Body)
	}
}
