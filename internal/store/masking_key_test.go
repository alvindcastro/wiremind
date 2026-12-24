package store

import (
	"bytes"
	"sync"
	"testing"

	"wiremind/internal/masking"
	"wiremind/internal/models"
)

func TestMaskingKeyIsSharedByEveryProcess(t *testing.T) {
	store := setupTestDB(t)
	defer store.Close()
	sqlDB, err := store.db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1) // each connection to :memory: is a separate database
	assertMaskingKeyIsShared(t, store)
}

// Every analyst must get the same tokens, so concurrent first uses have to
// agree on one key.
func assertMaskingKeyIsShared(t *testing.T, store *PostgresStore) {
	t.Helper()
	// Anyone who can reach the API can write settings. That must not let them
	// choose the key.
	if err := store.SaveConfig(&models.Config{Key: "masking_key", Value: "known"}); err != nil {
		t.Fatal(err)
	}

	keys := make([][]byte, 8)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key, err := store.MaskingKey()
			if err != nil {
				t.Errorf("masking key: %v", err)
			}
			keys[i] = key
		}()
	}
	wg.Wait()

	if len(keys[0]) != masking.KeySize || bytes.Equal(keys[0], make([]byte, masking.KeySize)) {
		t.Fatalf("expected a random %d-byte key, got %d bytes", masking.KeySize, len(keys[0]))
	}
	for _, key := range keys[1:] {
		if !bytes.Equal(key, keys[0]) {
			t.Fatal("concurrent first uses must agree on one key")
		}
	}
}
