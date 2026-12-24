package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"time"

	"gorm.io/gorm"

	"wiremind/internal/apikey"
	"wiremind/internal/models"
)

// ErrKeyRefused means the key is unknown, revoked, or expired. Any other error means
// the key could not be checked.
var ErrKeyRefused = errors.New("API key refused")

var keyNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// CreateAPIKey stores a new key and returns it. It cannot be shown again, because only
// its hash is kept. A nil expiry means the key does not expire.
func (s *PostgresStore) CreateAPIKey(name string, allow []apikey.Permission, expires *time.Time) (string, error) {
	if !keyNamePattern.MatchString(name) {
		return "", errors.New("a key name is up to 64 letters, digits, dots, dashes, and underscores")
	}
	if len(allow) == 0 {
		return "", errors.New("a key needs at least one permission")
	}
	keys, err := s.ListAPIKeys()
	if err != nil {
		return "", err
	}
	for _, k := range keys {
		if k.Name == name && k.Status(time.Now()) == "active" {
			return "", fmt.Errorf("an active key named %s exists. Revoke it first, or choose another name", name)
		}
	}
	id, key := apikey.New()
	row := models.APIKey{ID: id, Name: name, Hash: apikey.Hash(key), Permissions: allow, ExpiresAt: expires}
	if err := s.db.Create(&row).Error; err != nil {
		return "", err
	}
	return key, nil
}

// ListAPIKeys returns every key, newest first, with revoked and expired ones.
func (s *PostgresStore) ListAPIKeys() ([]models.APIKey, error) {
	var keys []models.APIKey
	err := s.db.Order("created_at desc").Find(&keys).Error
	return keys, err
}

// RevokeAPIKey stops the key with this name from working.
func (s *PostgresStore) RevokeAPIKey(name string) error {
	result := s.db.Model(&models.APIKey{}).Where("name = ? AND revoked_at IS NULL", name).Update("revoked_at", time.Now().UTC())
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return fmt.Errorf("no key named %s is left to revoke", name)
	}
	return nil
}

// CheckAPIKey returns the stored key. A revoked or expired key comes back together
// with ErrKeyRefused, so the log can say whose it was.
func (s *PostgresStore) CheckAPIKey(ctx context.Context, key string) (*models.APIKey, error) {
	id, ok := apikey.ID(key)
	if !ok {
		return nil, fmt.Errorf("%w: that is not a Wiremind key", ErrKeyRefused)
	}
	var row models.APIKey
	err := s.db.WithContext(ctx).First(&row, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) || err == nil && subtle.ConstantTimeCompare(row.Hash, apikey.Hash(key)) != 1 {
		return nil, fmt.Errorf("%w: unknown key", ErrKeyRefused)
	}
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if status := row.Status(now); status != "active" {
		return &row, fmt.Errorf("%w: this key is %s", ErrKeyRefused, status)
	}
	// Once a minute is exact enough, and saves a write on every request.
	if row.LastUsedAt == nil || now.Sub(*row.LastUsedAt) > time.Minute {
		if err := s.db.WithContext(ctx).Model(&row).Update("last_used_at", now).Error; err != nil {
			slog.Warn("api key: last use not recorded", "key_name", row.Name, "err", err)
		}
	}
	return &row, nil
}

// GetTokenLookups returns the newest lookups first.
func (s *PostgresStore) GetTokenLookups(limit int) ([]models.TokenLookup, error) {
	var lookups []models.TokenLookup
	err := s.db.Order("id desc").Limit(limit).Find(&lookups).Error
	return lookups, err
}
