package models

import "time"

// MITRERef links a finding to an ATT&CK technique.
type MITRERef struct {
	TechniqueID string `json:"technique_id"`
	Tactic      string `json:"tactic,omitempty"`
	Name        string `json:"name,omitempty"`
}

// Finding is one conclusion an agent drew from a job's evidence.
//
// Every address, name, and user agent has its own field. Description and Details
// repeat them as text, which cannot be masked reliably, so masked output is built
// from the fields alone.
type Finding struct {
	FindingID   string     `json:"finding_id"`
	Agent       string     `json:"agent"`
	Type        string     `json:"type"`
	Severity    string     `json:"severity"` // LOW, MEDIUM, HIGH, CRITICAL
	Confidence  float64    `json:"confidence"`
	Description string     `json:"description"`
	Details     string     `json:"details,omitempty"`
	Timestamp   time.Time  `json:"timestamp,omitzero"` // capture time of the evidence
	FlowID      string     `json:"flow_id,omitempty"`
	SrcIP       string     `json:"src_ip,omitempty"`
	DestIP      string     `json:"dest_ip,omitempty"`
	Query       string     `json:"query,omitempty"`
	SNI         string     `json:"sni,omitempty"`
	Host        string     `json:"host,omitempty"`
	UserAgent   string     `json:"user_agent,omitempty"`
	Cipher      string     `json:"cipher,omitempty"`
	MITRERefs   []MITRERef `json:"mitre_refs,omitempty"`
}

// AnalysisRun is the result of one agent run over one job. A run with no findings
// is still a result: it means the agents looked and found nothing.
type AnalysisRun struct {
	JobID       string         `gorm:"primaryKey" json:"-"`
	RunID       string         `gorm:"primaryKey" json:"run_id"`
	CreatedAt   time.Time      `gorm:"index" json:"created_at"`
	Summary     string         `json:"summary"`
	AttackChain map[string]any `gorm:"serializer:json" json:"attack_chain,omitempty"`
	Findings    []Finding      `gorm:"serializer:json" json:"findings"`
}

// JobFindings is the latest analysis of a job. Latest is nil when no agent has
// analyzed the job.
type JobFindings struct {
	JobID  string       `json:"job_id"`
	Latest *AnalysisRun `json:"latest"`
}
