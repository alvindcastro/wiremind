package store

import (
	"crypto/rand"
	"fmt"

	"gorm.io/gorm/clause"

	"wiremind/internal/masking"
	"wiremind/internal/models"
)

const maskingKeyID = 1

// MaskingKey returns the key that masks evidence, creating it on first use. All
// processes sharing this database get the same key, so every analyst sees the
// same token for the same host.
//
// Losing or replacing the key changes every token issued before.
func (s *PostgresStore) MaskingKey() ([]byte, error) {
	fresh := make([]byte, masking.KeySize)
	if _, err := rand.Read(fresh); err != nil {
		return nil, fmt.Errorf("masking key: %w", err)
	}
	row := models.MaskingKey{ID: maskingKeyID, Key: fresh}
	if err := s.db.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
		return nil, fmt.Errorf("masking key: %w", err)
	}

	var stored models.MaskingKey
	if err := s.db.First(&stored, maskingKeyID).Error; err != nil {
		return nil, fmt.Errorf("masking key: %w", err)
	}
	return stored.Key, nil
}
