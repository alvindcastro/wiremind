package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"gorm.io/gorm"

	"wiremind/internal/models"
)

const maxFindingsBytes = 64 << 20

// Types, agents, ciphers, and techniques leave masked output unchanged, so they must be
// identifiers. Free text could carry a hostname.
var (
	findingTypePattern    = regexp.MustCompile(`^[A-Z0-9_]{1,64}$`)
	findingAgentPattern   = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	findingCipherPattern  = regexp.MustCompile(`^[A-Za-z0-9_]{0,64}$`)
	mitreTechniquePattern = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	findingSeverities     = map[string]bool{"LOW": true, "MEDIUM": true, "HIGH": true, "CRITICAL": true}
)

func (s *Server) handleGetJobFindings(w http.ResponseWriter, r *http.Request) {
	id, ok := s.requireStoredJob(w, r)
	if !ok {
		return
	}
	run, err := s.store.GetLatestAnalysisRun(id)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, models.JobFindings{JobID: id, Latest: run})
}

func (s *Server) handleSaveJobFindings(w http.ResponseWriter, r *http.Request) {
	id, ok := s.requireStoredJob(w, r)
	if !ok {
		return
	}

	var run models.AnalysisRun
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxFindingsBytes)).Decode(&run); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "findings are too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if err := validateAnalysisRun(run); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	run.JobID = id
	run.CreatedAt = time.Now().UTC()
	if err := s.store.SaveAnalysisRun(&run); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	slog.Info("findings saved", "job_id", id, "run_id", run.RunID, "findings_count", len(run.Findings), "stage", "analysis")

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	s.writeJSON(w, map[string]any{"job_id": id, "run_id": run.RunID, "findings_count": len(run.Findings)})
}

// requireStoredJob returns the job ID from the path, or writes the error response
// and returns false.
func (s *Server) requireStoredJob(w http.ResponseWriter, r *http.Request) (string, bool) {
	if s.store == nil {
		http.Error(w, "persistence disabled", http.StatusNotImplemented)
		return "", false
	}
	id := r.PathValue("id")
	if _, err := s.store.GetJob(id); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			http.Error(w, "job not found", http.StatusNotFound)
		} else {
			http.Error(w, "database error", http.StatusInternalServerError)
		}
		return "", false
	}
	return id, true
}

func validateAnalysisRun(run models.AnalysisRun) error {
	if run.RunID == "" {
		return errors.New("run_id is required")
	}
	if run.Findings == nil {
		return errors.New("findings is required; send an empty list when nothing was found")
	}
	for i, f := range run.Findings {
		switch {
		case f.FindingID == "":
			return fmt.Errorf("findings[%d]: finding_id is required", i)
		case !findingTypePattern.MatchString(f.Type):
			return fmt.Errorf("findings[%d]: type must be an identifier such as DNS_NXDOMAIN", i)
		case !findingAgentPattern.MatchString(f.Agent):
			return fmt.Errorf("findings[%d]: agent must be an identifier such as DNSAgent", i)
		case !findingCipherPattern.MatchString(f.Cipher):
			return fmt.Errorf("findings[%d]: cipher must be a name such as TLS_RSA_WITH_RC4_128_SHA", i)
		case !findingSeverities[f.Severity]:
			return fmt.Errorf("findings[%d]: severity must be LOW, MEDIUM, HIGH, or CRITICAL", i)
		case f.Confidence < 0 || f.Confidence > 1:
			return fmt.Errorf("findings[%d]: confidence must be between 0 and 1", i)
		}
		for _, ref := range f.MITRERefs {
			if !mitreTechniquePattern.MatchString(ref.TechniqueID) {
				return fmt.Errorf("findings[%d]: technique_id must look like T1071 or T1071.004", i)
			}
		}
	}
	return nil
}
