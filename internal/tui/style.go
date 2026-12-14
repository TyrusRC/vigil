package tui

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/lipgloss"
)

var (
	isTTY = lipgloss.HasDarkBackground()

	// Colors
	colorCritical = lipgloss.Color("#FF0000")
	colorHigh     = lipgloss.Color("#FF6600")
	colorMedium   = lipgloss.Color("#FFAA00")
	colorLow      = lipgloss.Color("#00AAFF")
	colorInfo     = lipgloss.Color("#888888")
	colorGreen    = lipgloss.Color("#00CC66")
	colorDim      = lipgloss.Color("#666666")
	colorWhite    = lipgloss.Color("#FFFFFF")
	colorCyan     = lipgloss.Color("#00CCCC")

	// Severity badges
	badgeCritical = lipgloss.NewStyle().Bold(true).Foreground(colorWhite).Background(colorCritical).Padding(0, 1).Render
	badgeHigh     = lipgloss.NewStyle().Bold(true).Foreground(colorWhite).Background(colorHigh).Padding(0, 1).Render
	badgeMedium   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#000000")).Background(colorMedium).Padding(0, 1).Render
	badgeLow      = lipgloss.NewStyle().Bold(true).Foreground(colorWhite).Background(colorLow).Padding(0, 1).Render
	badgeInfo     = lipgloss.NewStyle().Foreground(colorWhite).Background(colorInfo).Padding(0, 1).Render

	// Text styles
	styleBold    = lipgloss.NewStyle().Bold(true)
	styleDim     = lipgloss.NewStyle().Foreground(colorDim)
	styleURL     = lipgloss.NewStyle().Foreground(colorCyan).Underline(true)
	styleParam   = lipgloss.NewStyle().Foreground(colorMedium).Bold(true)
	styleSuccess = lipgloss.NewStyle().Foreground(colorGreen).Bold(true)
	styleError   = lipgloss.NewStyle().Foreground(colorCritical)

	// Box styles
	boxStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorCyan).
			Padding(0, 2)
)

// SeverityBadge returns a colored severity badge.
func SeverityBadge(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return badgeCritical("CRIT")
	case "high":
		return badgeHigh("HIGH")
	case "medium":
		return badgeMedium("MED")
	case "low":
		return badgeLow("LOW")
	case "info", "information":
		return badgeInfo("INFO")
	default:
		return severity
	}
}

// displayVersion renders a version as "v1.2.3" whether or not it already has
// the "v", and leaves non-numeric values such as "dev" untouched.
func displayVersion(version string) string {
	v := strings.TrimPrefix(version, "v")
	if v != "" && v[0] >= '0' && v[0] <= '9' {
		return "v" + v
	}
	return version
}

// Banner prints the vigil startup banner.
func Banner(version string) {
	title := lipgloss.NewStyle().
		Bold(true).
		Foreground(colorCyan).
		Render("vigil")
	subtitle := styleDim.Render("context-aware vulnerability scanner")
	ver := styleDim.Render(displayVersion(version))
	fmt.Fprintf(os.Stderr, "\n  %s %s  %s\n\n", title, subtitle, ver)
}

// Target prints the target URL.
func Target(url string) {
	label := styleDim.Render("Target:")
	fmt.Fprintf(os.Stderr, "  %s %s\n", label, styleURL.Render(url))
}

// Phase prints a scan phase header.
func Phase(name string) {
	icon := styleDim.Render("›")
	fmt.Fprintf(os.Stderr, "  %s %s\n", icon, styleBold.Render(name))
}

// SubPhase prints a sub-phase detail.
func SubPhase(msg string) {
	fmt.Fprintf(os.Stderr, "    %s\n", styleDim.Render(msg))
}

// FindingCard holds all data for an inline finding display.
type FindingCard struct {
	Idx      int
	Severity string
	Type     string
	URL      string
	Param    string
	Evidence string
	// Confidence is shown beside the severity when it is below "medium", so an
	// unconfirmed CRITICAL does not read like a confirmed one.
	Confidence string
	Request    string
	Response   string
	Verified   bool
}

// FindingInline prints a single finding as a compact inline card.
func FindingInline(idx int, severity, findingType, url, param, evidence, confidence string) {
	PrintFindingCard(FindingCard{
		Idx: idx, Severity: severity, Type: findingType,
		URL: url, Param: param, Evidence: evidence, Confidence: confidence,
	})
}

// unconfirmedNote returns ", unconfirmed" for low-confidence findings.
func unconfirmedNote(confidence string) string {
	if confidence == "low" {
		return ", unconfirmed"
	}
	return ""
}

// PrintFindingCard renders a compact finding card for the terminal.
// Full request/response detail is in the web UI — terminal shows a summary.
func PrintFindingCard(c FindingCard) {
	if !enabled {
		// Headless: one-line output
		fmt.Fprintf(os.Stderr, "  [%s%s] %s | %s param=%s\n",
			strings.ToUpper(c.Severity), unconfirmedNote(c.Confidence), c.Type, c.URL, c.Param)
		return
	}
	badge := SeverityBadge(c.Severity) + styleDim.Render(unconfirmedNote(c.Confidence))
	num := styleDim.Render(fmt.Sprintf("#%d", c.Idx))

	fmt.Fprint(os.Stderr, "\r\033[K")
	fmt.Fprintf(os.Stderr, "\n  %s %s %s\n", num, badge, styleBold.Render(c.Type))
	fmt.Fprintf(os.Stderr, "     %s", styleURL.Render(c.URL))
	if c.Param != "" {
		fmt.Fprintf(os.Stderr, "  %s", styleParam.Render(c.Param))
	}
	fmt.Fprintln(os.Stderr)
	// Show evidence one-liner (the key proof, not raw HTTP)
	if c.Evidence != "" {
		ev := c.Evidence
		if len(ev) > 120 {
			ev = ev[:120] + "..."
		}
		ev = strings.ReplaceAll(ev, "\n", " ")
		fmt.Fprintf(os.Stderr, "     %s\n", styleDim.Render(ev))
	}
}

// Summary prints the severity summary counts.
func Summary(critical, high, medium, low, info int, duration string) {
	total := critical + high + medium + low + info
	parts := []string{}
	if critical > 0 {
		parts = append(parts, badgeCritical(fmt.Sprintf("%d", critical)))
	}
	if high > 0 {
		parts = append(parts, badgeHigh(fmt.Sprintf("%d", high)))
	}
	if medium > 0 {
		parts = append(parts, badgeMedium(fmt.Sprintf("%d", medium)))
	}
	if low > 0 {
		parts = append(parts, badgeLow(fmt.Sprintf("%d", low)))
	}
	if info > 0 {
		parts = append(parts, badgeInfo(fmt.Sprintf("%d", info)))
	}

	fmt.Fprintf(os.Stderr, "\n")
	if total == 0 {
		fmt.Fprintf(os.Stderr, "  %s No vulnerabilities found\n", styleSuccess.Render("✓"))
	} else {
		fmt.Fprintf(os.Stderr, "  %s %d findings  %s\n",
			styleBold.Render("Findings:"),
			total,
			strings.Join(parts, " "))
	}
	fmt.Fprintf(os.Stderr, "  %s %s\n\n", styleDim.Render("Duration:"), duration)
}

// SavedReport prints the auto-save notification.
func SavedReport(path string) {
	fmt.Fprintf(os.Stderr, "  %s %s\n", styleSuccess.Render("✓ Report saved:"), path)
}

// Error prints an error message.
func Error(msg string) {
	fmt.Fprintf(os.Stderr, "  %s %s\n", styleError.Render("✗"), msg)
}

// ProgressLine prints an inline progress update (overwrites current line).
func ProgressLine(phase string, current, total int, findings int, elapsed string) {
	pct := 0
	if total > 0 {
		pct = current * 100 / total
	}
	if !enabled {
		printPlainProgress(phase, current, total, pct, findings, elapsed)
		return
	}
	bar := renderBar(pct, 20)
	fmt.Fprintf(os.Stderr, "\r  %s %s %d/%d %s %s",
		styleDim.Render(elapsed),
		bar,
		current, total,
		styleDim.Render(phase),
		findingsCounter(findings))
}

func renderBar(pct, width int) string {
	filled := pct * width / 100
	empty := width - filled
	bar := strings.Repeat("█", filled) + strings.Repeat("░", empty)
	style := lipgloss.NewStyle().Foreground(colorCyan)
	return style.Render(bar) + styleDim.Render(fmt.Sprintf(" %d%%", pct))
}

func findingsCounter(n int) string {
	if n == 0 {
		return ""
	}
	return styleError.Render(fmt.Sprintf("(%d found)", n))
}

const (
	// plainProgressInterval is the minimum time between progress lines when
	// output is a log or pipe rather than a terminal.
	plainProgressInterval = 30 * time.Second
	// plainProgressStep is the percentage change that also triggers a line.
	plainProgressStep = 10
)

var (
	plainProgressMu   sync.Mutex
	plainProgressLast time.Time
	plainProgressPct  = -plainProgressStep
)

// printPlainProgress writes one newline-terminated status line, rate-limited,
// so logs and CI output are not flooded with carriage-return redraws.
func printPlainProgress(phase string, current, total, pct, findings int, elapsed string) {
	plainProgressMu.Lock()
	defer plainProgressMu.Unlock()
	now := time.Now()
	due := now.Sub(plainProgressLast) >= plainProgressInterval || pct-plainProgressPct >= plainProgressStep
	if !due && current != total {
		return
	}
	if current == total && plainProgressPct == pct {
		return
	}
	plainProgressLast, plainProgressPct = now, pct
	fmt.Fprintf(os.Stderr, "  [%s] %s %d/%d (%d%%), %d findings\n", elapsed, phase, current, total, pct, findings)
}
