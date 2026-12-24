package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"wiremind/config"
	"wiremind/internal/models"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

// PostgresStore handles database persistence for forensics results.
type PostgresStore struct {
	db *gorm.DB
}

// NewPostgresStore creates a new PostgreSQL store and runs migrations.
// postgresDSN quotes the password. An empty one would otherwise take the next setting as its
// value, and one with a space would be cut short.
func postgresDSN(cfg config.PostgresConfig) string {
	password := strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(cfg.Password)
	return fmt.Sprintf("host=%s user=%s password='%s' dbname=%s port=%d sslmode=%s TimeZone=UTC",
		cfg.Host, cfg.User, password, cfg.DBName, cfg.Port, cfg.SSLMode)
}

func NewPostgresStore(cfg config.PostgresConfig) (*PostgresStore, error) {
	db, err := gorm.Open(postgres.Open(postgresDSN(cfg)), &gorm.Config{
		Logger:                                   logger.Default.LogMode(logger.Silent),
		DisableForeignKeyConstraintWhenMigrating: true,
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: connect: %w", err)
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxIdleConns(10)
	sqlDB.SetMaxOpenConns(100)
	sqlDB.SetConnMaxLifetime(time.Hour)

	store := &PostgresStore{db: db}
	if err := store.AutoMigrate(); err != nil {
		return nil, fmt.Errorf("postgres: migrate: %w", err)
	}

	return store, nil
}

// AutoMigrate ensures all tables exist and match the GORM models.
// Postgres uses an advisory lock so concurrent service startups don't race.
func (s *PostgresStore) AutoMigrate() error {
	if s.db.Dialector.Name() == "postgres" {
		if err := s.db.Exec("SELECT pg_advisory_lock(7743382910)").Error; err != nil {
			return fmt.Errorf("advisory lock: %w", err)
		}
		defer s.db.Exec("SELECT pg_advisory_unlock(7743382910)")
	}

	return s.db.AutoMigrate(
		&models.Job{},
		&models.DeliveryState{},
		&models.DeliveryAttempt{},
		&models.AnalysisRun{},
		&models.EnrichedFlow{},
		&models.Flow{},
		&models.FlowHealth{},
		&models.DNSEvent{},
		&models.HTTPEvent{},
		&models.TLSEvent{},
		&models.ICMPEvent{},
		&models.EnrichedDNSEvent{},
		&models.EnrichedHTTPEvent{},
		&models.EnrichedTLSEvent{},
		&models.EnrichedICMPEvent{},
		&models.Entity{},
		&models.EntityObservation{},
		&models.Config{},
		&models.MaskingKey{},
		&models.TokenLookup{},
		&models.APIKey{},
		&models.IOCEntry{},
		&models.CaptureJob{},
	)
}

// SaveConfig persists or updates a configuration setting.
func (s *PostgresStore) SaveConfig(cfg *models.Config) error {
	return s.db.Save(cfg).Error
}

// GetConfig retrieves a configuration setting by key.
func (s *PostgresStore) GetConfig(key string) (*models.Config, error) {
	var cfg models.Config
	err := s.db.First(&cfg, "key = ?", key).Error
	return &cfg, err
}

// SaveIOCEntry persists a new IOC indicator.
func (s *PostgresStore) SaveIOCEntry(entry *models.IOCEntry) error {
	return s.db.Save(entry).Error
}

// DeleteIOCEntry removes an IOC entry by ID.
func (s *PostgresStore) DeleteIOCEntry(id string) error {
	return s.db.Delete(&models.IOCEntry{}, id).Error
}

// GetIOCEntries retrieves a list of custom indicators.
func (s *PostgresStore) GetIOCEntries(limit int) ([]models.IOCEntry, error) {
	var entries []models.IOCEntry
	err := s.db.Limit(limit).Order("created_at desc").Find(&entries).Error
	return entries, err
}

// SaveCaptureJob persists a live capture request.
func (s *PostgresStore) SaveCaptureJob(job *models.CaptureJob) error {
	return s.db.Save(job).Error
}

// GetCaptureJobs retrieves all capture jobs.
func (s *PostgresStore) GetCaptureJobs(limit int) ([]models.CaptureJob, error) {
	var jobs []models.CaptureJob
	err := s.db.Limit(limit).Order("created_at desc").Find(&jobs).Error
	return jobs, err
}

// UpdateCaptureJobStatus updates the status of a live capture.
func (s *PostgresStore) UpdateCaptureJobStatus(id uint, status string) error {
	return s.db.Model(&models.CaptureJob{}).Where("id = ?", id).Update("status", status).Error
}

// SaveJob persists a job record.
func (s *PostgresStore) SaveJob(job *models.Job) error {
	return s.db.Save(job).Error
}

// GetJob retrieves a job by ID.
func (s *PostgresStore) GetJob(id string) (*models.Job, error) {
	var job models.Job
	err := s.db.First(&job, "id = ?", id).Error
	return &job, err
}

// GetJobs retrieves all jobs with optional limit.
func (s *PostgresStore) GetJobs(limit int) ([]models.Job, error) {
	var jobs []models.Job
	err := s.db.Limit(limit).Order("created_at desc").Find(&jobs).Error
	return jobs, err
}

// SaveDeliveryState persists the delivery/HITL state for a parse job without mutating Job.Status.
func (s *PostgresStore) SaveDeliveryState(state *models.DeliveryState) error {
	if state == nil {
		return fmt.Errorf("delivery state is nil")
	}
	if state.JobID == "" {
		return fmt.Errorf("delivery state job_id is required")
	}
	return s.db.Save(state).Error
}

// GetDeliveryState retrieves the delivery/HITL state for a job.
func (s *PostgresStore) GetDeliveryState(jobID string) (*models.DeliveryState, error) {
	var state models.DeliveryState
	err := s.db.First(&state, "job_id = ?", jobID).Error
	return &state, err
}

// SaveDeliveryAttempt records one external delivery attempt.
func (s *PostgresStore) SaveDeliveryAttempt(attempt *models.DeliveryAttempt) error {
	if attempt == nil {
		return fmt.Errorf("delivery attempt is nil")
	}
	if attempt.JobID == "" {
		return fmt.Errorf("delivery attempt job_id is required")
	}
	if attempt.AttemptedAt.IsZero() {
		attempt.AttemptedAt = time.Now().UTC()
	}
	return s.db.Save(attempt).Error
}

// GetDeliveryAttempts retrieves delivery attempts for a job, newest first.
func (s *PostgresStore) GetDeliveryAttempts(jobID string, limit int) ([]models.DeliveryAttempt, error) {
	if limit <= 0 {
		limit = 50
	}
	var attempts []models.DeliveryAttempt
	err := s.db.Where("job_id = ?", jobID).
		Limit(limit).
		Order("attempted_at desc, id desc").
		Find(&attempts).Error
	return attempts, err
}

// CountDeliveryStatesByStatus counts delivery/HITL records by low-cardinality status.
func (s *PostgresStore) CountDeliveryStatesByStatus(status models.DeliveryStatus) (int64, error) {
	var count int64
	err := s.db.Model(&models.DeliveryState{}).Where("status = ?", status).Count(&count).Error
	return count, err
}

// SaveEnrichedResult persists the enriched evidence of one job.
func (s *PostgresStore) SaveEnrichedResult(jobID string, res models.EnrichedResult) error {
	return s.db.Transaction(func(tx *gorm.DB) error {
		// 1. Save Flows — skip flows this job already stored
		noConflictFlow := clause.OnConflict{DoNothing: true}
		for _, ef := range res.Flows {
			ef.JobID = jobID
			ef.Flow.JobID = jobID
			if err := tx.Clauses(noConflictFlow).Create(&ef.Flow).Error; err != nil {
				return err
			}
			if err := tx.Session(&gorm.Session{FullSaveAssociations: false}).
				Omit(clause.Associations).
				Clauses(noConflictFlow).
				Create(&ef).Error; err != nil {
				return err
			}
			if ef.FlowHealth != nil {
				health := *ef.FlowHealth
				health.JobID = jobID
				if err := tx.Clauses(noConflictFlow).Create(&health).Error; err != nil {
					return err
				}
			}
		}

		// 2. Save Events — use Create with DoNothing to skip duplicates
		noConflict := clause.OnConflict{DoNothing: true}

		for _, e := range res.DNS {
			if err := tx.Clauses(noConflict).Create(&e.Event).Error; err != nil {
				return err
			}
			e.JobID = jobID
			e.EventID = e.Event.ID
			if err := tx.Session(&gorm.Session{FullSaveAssociations: false}).Clauses(noConflict).Create(&e).Error; err != nil {
				return err
			}
		}

		for _, e := range res.HTTP {
			for _, text := range []*string{&e.Event.Method, &e.Event.URL, &e.Event.Host, &e.Event.UserAgent, &e.Event.ContentType} {
				*text = storableText(*text)
			}
			if err := tx.Clauses(noConflict).Create(&e.Event).Error; err != nil {
				return err
			}
			e.JobID = jobID
			e.EventID = e.Event.ID
			if err := tx.Session(&gorm.Session{FullSaveAssociations: false}).Clauses(noConflict).Create(&e).Error; err != nil {
				return err
			}
		}

		for _, e := range res.TLS {
			e.Event.SNI = storableText(e.Event.SNI)
			if err := tx.Clauses(noConflict).Create(&e.Event).Error; err != nil {
				return err
			}
			e.JobID = jobID
			e.EventID = e.Event.ID
			if err := tx.Session(&gorm.Session{FullSaveAssociations: false}).Clauses(noConflict).Create(&e).Error; err != nil {
				return err
			}
		}

		for _, e := range res.ICMP {
			if err := tx.Clauses(noConflict).Create(&e.Event).Error; err != nil {
				return err
			}
			e.JobID = jobID
			e.EventID = e.Event.ID
			if err := tx.Session(&gorm.Session{FullSaveAssociations: false}).Clauses(noConflict).Create(&e).Error; err != nil {
				return err
			}
		}

		return nil
	})
}

// storableText replaces the bytes Postgres rejects in text columns: NUL and
// invalid UTF-8. Captured text can hold either, and one rejected row would roll
// back the whole job. Columns stored as JSON are already escaped.
func storableText(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
}

// GetFlows retrieves enriched flows with optional filtering.
func (s *PostgresStore) GetFlows(limit int, jobID string, srcIP string, dstIP string, protocol string) ([]models.EnrichedFlow, error) {
	var flows []models.EnrichedFlow
	query := s.db.Preload("Flow").Preload("FlowHealth")

	if jobID != "" {
		query = query.Where("job_id = ?", jobID)
	}

	if srcIP != "" || dstIP != "" || protocol != "" {
		flowQuery := tx(s.db)
		if srcIP != "" {
			flowQuery = flowQuery.Where("src_ip = ?", srcIP)
		}
		if dstIP != "" {
			flowQuery = flowQuery.Where("dst_ip = ?", dstIP)
		}
		if protocol != "" {
			flowQuery = flowQuery.Where("protocol = ?", protocol)
		}
		// Use a subquery to filter EnrichedFlows by their associated Flow properties
		query = query.Where("flow_id IN (?)", flowQuery.Model(&models.Flow{}).Select("flow_id"))
	}

	err := query.Limit(limit).Order("created_at desc").Find(&flows).Error
	return flows, err
}

// tx is a helper to get a clean DB object for subqueries
func tx(db *gorm.DB) *gorm.DB {
	return db.Session(&gorm.Session{})
}

// GetDNSEvents retrieves enriched DNS events with optional filtering.
func (s *PostgresStore) GetDNSEvents(limit int, jobID string, query string) ([]models.EnrichedDNSEvent, error) {
	var events []models.EnrichedDNSEvent
	dbQuery := s.db.Preload("Event")

	if jobID != "" {
		dbQuery = dbQuery.Where("job_id = ?", jobID)
	}

	if query != "" {
		// Questions are stored as JSON text. Matching up to the "type" key keeps
		// the search inside the name value.
		pattern := `%"name":"%` + strings.ToLower(query) + `%","type":"%`
		eventQuery := tx(s.db).Where("LOWER(questions) LIKE ?", pattern)
		dbQuery = dbQuery.Where("event_id IN (?)", eventQuery.Model(&models.DNSEvent{}).Select("id"))
	}

	err := dbQuery.Limit(limit).Order("created_at desc").Find(&events).Error
	return events, err
}

// GetTLSEvents retrieves enriched TLS events with optional filtering.
func (s *PostgresStore) GetTLSEvents(limit int, jobID string, sni string) ([]models.EnrichedTLSEvent, error) {
	var events []models.EnrichedTLSEvent
	dbQuery := s.db.Preload("Event")

	if jobID != "" {
		dbQuery = dbQuery.Where("job_id = ?", jobID)
	}

	if sni != "" {
		eventQuery := tx(s.db).Where("sni LIKE ?", "%"+sni+"%")
		dbQuery = dbQuery.Where("event_id IN (?)", eventQuery.Model(&models.TLSEvent{}).Select("id"))
	}

	err := dbQuery.Limit(limit).Order("created_at desc").Find(&events).Error
	return events, err
}

// GetHTTPEvents retrieves enriched HTTP events with optional filtering.
func (s *PostgresStore) GetHTTPEvents(limit int, jobID string, host string) ([]models.EnrichedHTTPEvent, error) {
	var events []models.EnrichedHTTPEvent
	dbQuery := s.db.Preload("Event")

	if jobID != "" {
		dbQuery = dbQuery.Where("job_id = ?", jobID)
	}

	if host != "" {
		eventQuery := tx(s.db).Where("host LIKE ?", "%"+host+"%")
		dbQuery = dbQuery.Where("event_id IN (?)", eventQuery.Model(&models.HTTPEvent{}).Select("id"))
	}

	err := dbQuery.Limit(limit).Order("created_at desc").Find(&events).Error
	return events, err
}

// GetICMPEvents retrieves enriched ICMP events with optional filtering.
func (s *PostgresStore) GetICMPEvents(limit int, jobID string) ([]models.EnrichedICMPEvent, error) {
	var events []models.EnrichedICMPEvent
	dbQuery := s.db.Preload("Event")

	if jobID != "" {
		dbQuery = dbQuery.Where("job_id = ?", jobID)
	}

	err := dbQuery.Limit(limit).Order("created_at desc").Find(&events).Error
	return events, err
}

// Ping checks if the database is reachable.
func (s *PostgresStore) Ping(ctx context.Context) error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.PingContext(ctx)
}

// Close closes the database connection.
func (s *PostgresStore) Close() error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// NewTestStore creates a store with an existing DB for testing.
func NewTestStore(db *gorm.DB) *PostgresStore {
	s := &PostgresStore{db: db}
	s.AutoMigrate()
	return s
}
