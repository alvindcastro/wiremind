package store

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"wiremind/internal/apikey"
	"wiremind/internal/models"
)

func TestAPIKeyLifecycle(t *testing.T) {
	st, ctx := setupTestDB(t), context.Background()
	key, err := st.CreateAPIKey("sam", []apikey.Permission{apikey.Read, apikey.Write}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.CheckAPIKey(ctx, key)
	if err != nil || got.Name != "sam" || len(got.Permissions) != 2 || got.Permissions[0] != apikey.Read {
		t.Fatalf("expected sam's key, got %+v err=%v", got, err)
	}

	// The database must not be enough to use a key.
	var row models.APIKey
	if err := st.db.First(&row).Error; err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(row.Hash, []byte(key)) || len(row.Hash) != 32 || row.LastUsedAt == nil {
		t.Errorf("expected a hash and a time of last use, got %+v", row)
	}

	id, _ := apikey.ID(key)
	_, other := apikey.New()
	for name, bad := range map[string]string{
		"empty": "", "not a key": "hello", "unknown": other, "right ID, wrong secret": "wm_" + id + other[len("wm_")+len(id):],
	} {
		if k, err := st.CheckAPIKey(ctx, bad); !errors.Is(err, ErrKeyRefused) || k != nil {
			t.Errorf("%s: expected a refusal without a key, got %+v err=%v", name, k, err)
		}
	}

	if _, err := st.CreateAPIKey("sam", []apikey.Permission{apikey.Read}, nil); err == nil {
		t.Error("two active keys must not share a name, or the log could not tell them apart")
	}
	if err := st.RevokeAPIKey("sam"); err != nil {
		t.Fatal(err)
	}
	if k, err := st.CheckAPIKey(ctx, key); !errors.Is(err, ErrKeyRefused) || k == nil || k.Name != "sam" {
		t.Errorf("expected a refusal that names the revoked key, got %+v err=%v", k, err)
	}
	if err := st.RevokeAPIKey("sam"); err == nil {
		t.Error("revoking a revoked key must be an error")
	}
	if _, err := st.CreateAPIKey("sam", []apikey.Permission{apikey.Read}, nil); err != nil {
		t.Errorf("a revoked name can be used again: %v", err)
	}
	if keys, err := st.ListAPIKeys(); err != nil || len(keys) != 2 {
		t.Errorf("expected both keys in the list, got %d err=%v", len(keys), err)
	}
}

func TestExpiredAPIKeyIsRefused(t *testing.T) {
	st := setupTestDB(t)
	past := time.Now().Add(-time.Second)
	key, err := st.CreateAPIKey("old", []apikey.Permission{apikey.Read}, &past)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CheckAPIKey(context.Background(), key); !errors.Is(err, ErrKeyRefused) {
		t.Errorf("expected a refusal, got %v", err)
	}
}

// Names go into the log, and a key that allows nothing is a mistake.
func TestCreateAPIKeyChecksItsInput(t *testing.T) {
	st := setupTestDB(t)
	for _, name := range []string{"", "two words", "a\nb", "-x", "../x"} {
		if _, err := st.CreateAPIKey(name, []apikey.Permission{apikey.Read}, nil); err == nil {
			t.Errorf("name %q must be refused", name)
		}
	}
	if _, err := st.CreateAPIKey("ok", nil, nil); err == nil {
		t.Error("a key without permissions must be refused")
	}
}
