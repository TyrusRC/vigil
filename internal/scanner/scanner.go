package scanner

import (
	"fmt"
	"sync"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/scanstore"
	"github.com/TyrusRC/vigil/internal/tools"
	"github.com/TyrusRC/vigil/internal/zap"
)

// Config holds scanner configuration.
type Config struct {
	// Execution settings
	Timeout     time.Duration
	Concurrency int
	Verbose     bool

	// Request settings
	Headers   map[string]string
	Cookies   string
	Data      string
	Method    string
	UserAgent string

	// Network settings
	ProxyURL string
	Insecure bool

	// Output settings
	OutputDir string
	// Redact, when set, masks credentials in partial results before they are
	// written to OutputDir.
	Redact func(core.Findings)

	// Store and ScanID, when set, record every external-tool run of this scan
	// in the shared scan database. A nil Store disables recording.
	Store  *scanstore.Store
	ScanID string

	// Thorough enables extra external tools (commix, feroxbuster, katana)
	// in addition to the core set (sqlmap, dalfox, nikto, nuclei).
	Thorough bool

	// ZAP makes OWASP ZAP a part of the scan. When it is set and ZAP is not
	// installed, the scan is incomplete. Nil scans without ZAP on purpose.
	ZAP *zap.Settings

	// Resume settings. CheckpointPath, when set, records scan progress per
	// target so an interrupted scan can resume. ResumePath, when set, loads a
	// prior checkpoint: already-scanned targets are skipped and their findings
	// are carried forward. They are usually the same path.
	CheckpointPath string
	ResumePath     string

	// OnFinding is invoked for every finding produced by any tool (internal or
	// external) as soon as it arrives. Lets the web UI stream live results
	// without waiting for scan completion. May be nil. Must be safe for
	// concurrent use.
	OnFinding func(*core.Finding) `json:"-"`
}

// DefaultConfig returns the default scanner configuration.
func DefaultConfig() *Config {
	return &Config{
		Timeout:     30 * time.Minute,
		Concurrency: 3,
		Verbose:     false,
		Method:      "GET",
		Headers:     make(map[string]string),
	}
}

// ScanSummary contains aggregated scan statistics.
type ScanSummary struct {
	TotalFindings int
	Critical      int
	High          int
	Medium        int
	Low           int
	Info          int
}

// ScanResult contains the results of a scan.
type ScanResult struct {
	Targets      []string      `json:"targets"`
	Findings     core.Findings `json:"findings"`
	Technologies []string      `json:"technologies,omitempty"`
	ToolsRun     int           `json:"tools_run"`
	ToolsSkipped int           `json:"tools_skipped"`
	StartTime    time.Time     `json:"start_time"`
	EndTime      time.Time     `json:"end_time"`
	Duration     time.Duration `json:"duration"`
	Errors       []string      `json:"errors,omitempty"`
	// Authenticated is true when the scan ran with a login, saved session,
	// cookie or Authorization header. It changes how findings are scored.
	Authenticated bool `json:"authenticated,omitempty"`

	// Complete is true when every planned check ran on every target. StopReason
	// says why not (one of the Stop constants) and TargetStatus breaks it down.
	// The report writes them at its top level.
	Complete     bool           `json:"-"`
	StopReason   string         `json:"-"`
	TargetStatus []TargetStatus `json:"-"`
}

// Summary returns aggregated statistics for the scan.
func (r *ScanResult) Summary() ScanSummary {
	counts := r.Findings.CountBySeverity()
	return ScanSummary{
		TotalFindings: r.Findings.Count(),
		Critical:      counts[core.SeverityCritical],
		High:          counts[core.SeverityHigh],
		Medium:        counts[core.SeverityMedium],
		Low:           counts[core.SeverityLow],
		Info:          counts[core.SeverityInfo],
	}
}

// HasCritical returns true if there are critical findings.
func (r *ScanResult) HasCritical() bool {
	for _, f := range r.Findings {
		if f.Severity == core.SeverityCritical {
			return true
		}
	}
	return false
}

// HasHighOrCritical returns true if there are high or critical findings.
func (r *ScanResult) HasHighOrCritical() bool {
	for _, f := range r.Findings {
		if f.Severity == core.SeverityCritical || f.Severity == core.SeverityHigh {
			return true
		}
	}
	return false
}

// Scanner orchestrates security scans using multiple tools.
type Scanner struct {
	targets         []*core.Target
	tools           []tools.Tool
	config          *Config
	internalScanner *InternalScanner
	enableInternal  bool
	mu              sync.RWMutex
}

// New creates a new Scanner instance.
func New() *Scanner {
	return &Scanner{
		targets:        make([]*core.Target, 0),
		tools:          make([]tools.Tool, 0),
		config:         DefaultConfig(),
		enableInternal: true, // Enable internal scanning by default
	}
}

// EnableInternalScanner enables or disables the internal scanner.
func (s *Scanner) EnableInternalScanner(enable bool) {
	s.mu.Lock()
	s.enableInternal = enable
	s.mu.Unlock()
}

// SetInternalConfig sets the internal scanner configuration.
func (s *Scanner) SetInternalConfig(config *InternalScanConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.config.browserTransport(config)
	internal, err := NewInternalScanner(config)
	if err != nil {
		return err
	}
	s.internalScanner = internal
	return nil
}

// AddTarget adds a target URL to scan.
func (s *Scanner) AddTarget(rawURL string) error {
	target, err := core.NewTarget(rawURL)
	if err != nil {
		return fmt.Errorf("invalid target: %w", err)
	}

	s.mu.Lock()
	s.targets = append(s.targets, target)
	s.mu.Unlock()

	return nil
}

// Targets returns the list of targets.
func (s *Scanner) Targets() []*core.Target {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]*core.Target, len(s.targets))
	copy(result, s.targets)
	return result
}

// RegisterTool registers a tool for scanning.
func (s *Scanner) RegisterTool(tool tools.Tool) {
	s.mu.Lock()
	s.tools = append(s.tools, tool)
	s.mu.Unlock()
}

// Tools returns the list of registered tools.
func (s *Scanner) Tools() []tools.Tool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]tools.Tool, len(s.tools))
	copy(result, s.tools)
	return result
}

// SetConfig sets the scanner configuration.
func (s *Scanner) SetConfig(config *Config) {
	s.mu.Lock()
	s.config = config
	s.mu.Unlock()
}

// Close releases resources held by the scanner, including the internal
// scanner's headless browser pool and OOB client. It is safe to call
// multiple times and safe to call on a scanner that never ran.
func (s *Scanner) Close() {
	s.mu.RLock()
	internal := s.internalScanner
	s.mu.RUnlock()

	if internal != nil {
		internal.Close()
	}
}

// CoverageData returns the internal scanner's coverage tracker, or nil
// if the internal scanner was not enabled.
func (s *Scanner) CoverageData() *CoverageTracker {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.internalScanner == nil {
		return nil
	}
	return s.internalScanner.CoverageData()
}

// Config returns the current configuration.
func (s *Scanner) Config() *Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.config
}

