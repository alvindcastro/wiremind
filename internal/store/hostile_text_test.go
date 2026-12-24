package store

import (
	"testing"

	"wiremind/internal/models"
)

func TestHostileTextDoesNotDiscardTheCapture(t *testing.T) {
	store := setupTestDB(t)
	defer store.Close()
	assertHostileTextIsStored(t, store)
}

// Postgres rejects NUL and invalid UTF-8 in text columns. Both can appear in
// captured traffic, and one rejected row rolls back the whole job.
func assertHostileTextIsStored(t *testing.T, store *PostgresStore) {
	t.Helper()
	const raw, want = "a\x00b\xffc", "a\uFFFDb\uFFFDc"
	res := captureResult(1, raw)
	res.HTTP[0].Event = models.HTTPEvent{
		Method: raw, URL: raw, Host: raw, UserAgent: raw, ContentType: raw,
		Headers: map[string]string{"X-Raw": raw},
	}
	if err := store.SaveEnrichedResult(jobA, res); err != nil {
		t.Fatalf("hostile text must not fail the save: %v", err)
	}

	tls, err := store.GetTLSEvents(10, jobA, "")
	if err != nil || len(tls) != 1 || tls[0].Event.SNI != want {
		t.Fatalf("unexpected TLS events: %+v err=%v", tls, err)
	}
	http, err := store.GetHTTPEvents(10, jobA, "")
	if err != nil || len(http) != 1 {
		t.Fatalf("unexpected HTTP events: %+v err=%v", http, err)
	}
	event := http[0].Event
	for field, got := range map[string]string{
		"method": event.Method, "url": event.URL, "host": event.Host,
		"user_agent": event.UserAgent, "content_type": event.ContentType,
	} {
		if got != want {
			t.Errorf("%s: expected %q, got %q", field, want, got)
		}
	}
	if dns, err := store.GetDNSEvents(10, jobA, ""); err != nil || len(dns) != 1 {
		t.Fatalf("unexpected DNS events: %+v err=%v", dns, err)
	}
	if res.TLS[0].Event.SNI != raw {
		t.Error("saving must not change the caller's evidence")
	}
}
