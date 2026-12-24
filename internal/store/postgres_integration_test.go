//go:build integration

package store

import (
	"fmt"
	"os"
	"testing"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// openPostgres returns a connection to a private schema that is dropped when
// the test ends. It reads WIREMIND_TEST_POSTGRES_DSN and skips when unset.
func openPostgres(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := os.Getenv("WIREMIND_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("WIREMIND_TEST_POSTGRES_DSN is not set")
	}
	admin, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	schema := fmt.Sprintf("wiremind_test_%d", time.Now().UnixNano())
	if err := admin.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		t.Fatalf("create schema: %v", err)
	}
	db, err := gorm.Open(postgres.Open(dsn+" search_path="+schema), &gorm.Config{
		Logger:                                   logger.Default.LogMode(logger.Silent),
		DisableForeignKeyConstraintWhenMigrating: true,
	})
	if err != nil {
		t.Fatalf("connect to schema: %v", err)
	}
	t.Cleanup(func() {
		admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		for _, conn := range []*gorm.DB{db, admin} {
			if sqlDB, err := conn.DB(); err == nil {
				sqlDB.Close()
			}
		}
	})
	return db
}

func setupPostgresStore(t *testing.T) *PostgresStore {
	t.Helper()
	store := &PostgresStore{db: openPostgres(t)}
	if err := store.AutoMigrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return store
}

func TestPostgresEvidenceIsScopedByJob(t *testing.T) {
	assertEvidenceIsScopedByJob(t, setupPostgresStore(t))
}

func TestPostgresDNSQueryMatchesQuestionNames(t *testing.T) {
	assertDNSQueryMatchesQuestionNames(t, setupPostgresStore(t))
}

func TestPostgresThreatsAreExplained(t *testing.T) {
	assertThreatsAreExplained(t, setupPostgresStore(t))
}

func TestPostgresHostileTextDoesNotDiscardTheCapture(t *testing.T) {
	assertHostileTextIsStored(t, setupPostgresStore(t))
}

func TestPostgresMaskingKeyIsSharedByEveryProcess(t *testing.T) {
	assertMaskingKeyIsShared(t, setupPostgresStore(t))
}

func TestPostgresFindingsAreStoredByJobAndRun(t *testing.T) {
	assertFindingsAreStoredByJobAndRun(t, setupPostgresStore(t))
}

// Databases created before job scoping made flow_id unique across all jobs.
func TestPostgresMigratesGloballyUniqueFlowIDs(t *testing.T) {
	db := openPostgres(t)
	for _, table := range []string{"flows", "enriched_flows"} {
		if err := db.Exec(fmt.Sprintf(`CREATE TABLE %[1]s (
			id bigserial PRIMARY KEY, created_at timestamptz, updated_at timestamptz, deleted_at timestamptz,
			flow_id text, CONSTRAINT uni_%[1]s_flow_id UNIQUE (flow_id))`, table)).Error; err != nil {
			t.Fatalf("create legacy %s: %v", table, err)
		}
		if err := db.Exec(fmt.Sprintf("INSERT INTO %s (created_at, flow_id) VALUES (now(), ?)", table), sharedFlowID).Error; err != nil {
			t.Fatalf("seed legacy %s: %v", table, err)
		}
	}

	store := &PostgresStore{db: db}
	for range 2 { // the API and the worker both migrate at startup
		if err := store.AutoMigrate(); err != nil {
			t.Fatalf("migrate: %v", err)
		}
	}
	saveTwoCaptures(t, store)

	flows, err := store.GetFlows(10, "", "", "", "")
	if err != nil {
		t.Fatalf("get flows: %v", err)
	}
	jobs := map[string]int{}
	for _, flow := range flows {
		jobs[flow.JobID]++
	}
	if len(flows) != 3 || jobs[""] != 1 || jobs[jobA] != 1 || jobs[jobB] != 1 {
		t.Fatalf("expected the legacy flow plus one per job, got %v", jobs)
	}
}
