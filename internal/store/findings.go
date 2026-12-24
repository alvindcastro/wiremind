package store

import (
	"gorm.io/gorm/clause"

	"wiremind/internal/models"
)

// SaveAnalysisRun stores the result of one agent run. Saving the same run again
// replaces it, so a client can retry safely.
func (s *PostgresStore) SaveAnalysisRun(run *models.AnalysisRun) error {
	row := *run
	row.Summary = storableText(row.Summary)
	return s.db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&row).Error
}

// GetLatestAnalysisRun returns the newest run for a job, or
// gorm.ErrRecordNotFound when no agent has analyzed it.
func (s *PostgresStore) GetLatestAnalysisRun(jobID string) (*models.AnalysisRun, error) {
	var run models.AnalysisRun
	err := s.db.Where("job_id = ?", jobID).Order("created_at DESC, run_id DESC").Take(&run).Error
	if err != nil {
		return nil, err
	}
	return &run, nil
}
