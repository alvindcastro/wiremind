package models

import (
	"time"

	"gorm.io/gorm"
)

// Config represents a dynamic runtime configuration setting.
type Config struct {
	gorm.Model
	Key   string `gorm:"uniqueIndex" json:"key"`
	Value string `json:"value"`
}

// MaskingKey is the one key that masks evidence for every user of this database.
// It is separate from Config because the API can write Config, and a caller must
// not be able to choose the key.
type MaskingKey struct {
	ID  uint   `gorm:"primaryKey" json:"-"`
	Key []byte `gorm:"not null" json:"-"`
}

// IOCEntry represents a persistent indicator of compromise.
type IOCEntry struct {
	gorm.Model
	Indicator string      `gorm:"index" json:"indicator"`
	Type      IOCType     `json:"type"`     // ip, domain, hash
	Source    string      `json:"source"`   // e.g. "custom", "manual"
	Severity  IOCSeverity `json:"severity"` // low, medium, high, critical
	Tags      []string    `gorm:"serializer:json" json:"tags,omitempty"`
}

// CaptureJob represents a request to start a live packet capture.
type CaptureJob struct {
	gorm.Model
	Interface string `json:"interface"`
	Filter    string `json:"filter"`
	Status    string `json:"status"` // running, stopped
}

// TokenLookup records that someone asked for the real value behind a masked token.
// It never holds the value.
type TokenLookup struct {
	ID        uint      `gorm:"primaryKey"`
	CreatedAt time.Time `gorm:"index"`
	JobID     string    `gorm:"index"`
	Token     string
}
