package models

import (
	"time"

	"gorm.io/gorm"
)

type DeliveryStatus string

const (
	DeliveryStatusPending     DeliveryStatus = "pending"
	DeliveryStatusPendingHITL DeliveryStatus = "pending_hitl"
	DeliveryStatusApproved    DeliveryStatus = "approved"
	DeliveryStatusRejected    DeliveryStatus = "rejected"
	DeliveryStatusDelivering  DeliveryStatus = "delivering"
	DeliveryStatusDelivered   DeliveryStatus = "delivered"
	DeliveryStatusFailed      DeliveryStatus = "failed"
)

type DeliveryChannel string

const (
	DeliveryChannelSlack      DeliveryChannel = "slack"
	DeliveryChannelEmail      DeliveryChannel = "email"
	DeliveryChannelJira       DeliveryChannel = "jira"
	DeliveryChannelS3         DeliveryChannel = "s3"
	DeliveryChannelConfluence DeliveryChannel = "confluence"
)

type DeliveryAttemptStatus string

const (
	DeliveryAttemptSuccess        DeliveryAttemptStatus = "success"
	DeliveryAttemptFailure        DeliveryAttemptStatus = "failure"
	DeliveryAttemptRetryScheduled DeliveryAttemptStatus = "retry_scheduled"
	DeliveryAttemptDryRun         DeliveryAttemptStatus = "dry_run"
)

type DeliveryState struct {
	JobID         string         `gorm:"primaryKey" json:"job_id"`
	Status        DeliveryStatus `gorm:"index" json:"status"`
	WorkflowRunID string         `gorm:"index" json:"workflow_run_id,omitempty"`
	RetryCount    int            `json:"retry_count"`
	LastError     string         `json:"last_error,omitempty"`
	ArtifactPaths []string       `gorm:"serializer:json" json:"artifact_paths,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	DeletedAt     gorm.DeletedAt `gorm:"index" json:"-"`
}

type DeliveryAttempt struct {
	ID            uint                  `gorm:"primaryKey" json:"id"`
	JobID         string                `gorm:"index" json:"job_id"`
	Channel       DeliveryChannel       `gorm:"index" json:"channel"`
	Status        DeliveryAttemptStatus `gorm:"index" json:"status"`
	WorkflowRunID string                `gorm:"index" json:"workflow_run_id,omitempty"`
	ArtifactPath  string                `json:"artifact_path,omitempty"`
	Error         string                `json:"error,omitempty"`
	DurationMS    int64                 `json:"duration_ms"`
	AttemptedAt   time.Time             `gorm:"index" json:"attempted_at"`
	CreatedAt     time.Time             `json:"created_at"`
}

type DeliverySummary struct {
	JobID     string            `json:"job_id"`
	State     *DeliveryState    `json:"state,omitempty"`
	Attempts  []DeliveryAttempt `json:"attempts"`
	UpdatedAt time.Time         `json:"updated_at,omitempty"`
}
