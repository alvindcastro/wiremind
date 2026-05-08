package enrichment

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"wiremind/internal/models"
	"wiremind/internal/observability"
)

// ThreatIntelClient interfaces with external APIs (VirusTotal, AbuseIPDB).
// It includes a simple in-memory cache to avoid redundant API calls.
type ThreatIntelClient struct {
	vtKey        string
	abuseIPKey   string
	client       *http.Client
	cache        map[string]cacheEntry
	cacheMu      sync.RWMutex
	cacheTTL     time.Duration
	vtBaseURL    string
	abuseBaseURL string
}

type cacheEntry struct {
	results []models.ThreatIntelResult
	expiry  time.Time
}

func NewThreatIntelClient(timeout time.Duration, cacheTTL time.Duration) *ThreatIntelClient {
	return &ThreatIntelClient{
		vtKey:        os.Getenv("VIRUSTOTAL_API_KEY"),
		abuseIPKey:   os.Getenv("ABUSEIPDB_API_KEY"),
		client:       &http.Client{Timeout: timeout},
		cache:        make(map[string]cacheEntry),
		cacheTTL:     cacheTTL,
		vtBaseURL:    "https://www.virustotal.com/api/v3",
		abuseBaseURL: "https://api.abuseipdb.com/api/v2",
	}
}

// Lookup queries all enabled threat intel sources for an indicator (IP or domain).
func (c *ThreatIntelClient) Lookup(indicator string) []models.ThreatIntelResult {
	if indicator == "" {
		return nil
	}

	// 1. Check Cache
	c.cacheMu.RLock()
	entry, ok := c.cache[indicator]
	c.cacheMu.RUnlock()
	if ok && time.Now().Before(entry.expiry) {
		observability.DefaultMetrics().RecordThreatIntelCache(observability.CacheHit)
		return entry.results
	}
	observability.DefaultMetrics().RecordThreatIntelCache(observability.CacheMiss)

	// 2. Query APIs
	var results []models.ThreatIntelResult
	var resultsMu sync.Mutex
	var wg sync.WaitGroup

	if c.vtKey != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			if res, err := c.queryVirusTotal(indicator); err == nil {
				observability.DefaultMetrics().ObserveDependencyLatency("threatintel", "virustotal", "success", time.Since(start))
				resultsMu.Lock()
				results = append(results, *res)
				resultsMu.Unlock()
			} else {
				class := threatIntelErrorClass(err)
				observability.DefaultMetrics().ObserveDependencyLatency("threatintel", "virustotal", class, time.Since(start))
				observability.DefaultMetrics().RecordDependencyError("threatintel", "virustotal", class)
			}
		}()
	}

	if c.abuseIPKey != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			if res, err := c.queryAbuseIPDB(indicator); err == nil {
				observability.DefaultMetrics().ObserveDependencyLatency("threatintel", "abuseipdb", "success", time.Since(start))
				resultsMu.Lock()
				results = append(results, *res)
				resultsMu.Unlock()
			} else {
				class := threatIntelErrorClass(err)
				observability.DefaultMetrics().ObserveDependencyLatency("threatintel", "abuseipdb", class, time.Since(start))
				observability.DefaultMetrics().RecordDependencyError("threatintel", "abuseipdb", class)
			}
		}()
	}

	wg.Wait()

	// 3. Update Cache
	if len(results) > 0 {
		c.cacheMu.Lock()
		c.cache[indicator] = cacheEntry{
			results: results,
			expiry:  time.Now().Add(c.cacheTTL),
		}
		c.cacheMu.Unlock()
	}

	return results
}

func threatIntelErrorClass(err error) string {
	if err == nil {
		return "success"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "status 429"):
		return "http_429"
	case strings.Contains(msg, "status 5"):
		return "http_5xx"
	case strings.Contains(msg, "status 4"):
		return "http_4xx"
	default:
		return "request_error"
	}
}

func (c *ThreatIntelClient) queryVirusTotal(indicator string) (*models.ThreatIntelResult, error) {
	url := fmt.Sprintf("%s/ip_addresses/%s", c.vtBaseURL, indicator)
	// VT v3 uses the same endpoint for domains if we detect it's not an IP,
	// but for simplicity this implementation assumes IP.

	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("x-apikey", c.vtKey)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vt: status %d", resp.StatusCode)
	}

	var data struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious int `json:"malicious"`
				} `json:"last_analysis_stats"`
				Tags []string `json:"tags"`
			} `json:"attributes"`
		} `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}

	return &models.ThreatIntelResult{
		Indicator: indicator,
		Source:    "virustotal",
		Malicious: data.Data.Attributes.LastAnalysisStats.Malicious > 0,
		Score:     data.Data.Attributes.LastAnalysisStats.Malicious,
		Tags:      data.Data.Attributes.Tags,
	}, nil
}

func (c *ThreatIntelClient) queryAbuseIPDB(indicator string) (*models.ThreatIntelResult, error) {
	url := fmt.Sprintf("%s/check?ipAddress=%s", c.abuseBaseURL, indicator)

	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Key", c.abuseIPKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("abuseipdb: status %d", resp.StatusCode)
	}

	var data struct {
		Data struct {
			AbuseConfidenceScore int `json:"abuseConfidenceScore"`
		} `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}

	return &models.ThreatIntelResult{
		Indicator: indicator,
		Source:    "abuseipdb",
		Malicious: data.Data.AbuseConfidenceScore > 50,
		Score:     data.Data.AbuseConfidenceScore,
	}, nil
}
