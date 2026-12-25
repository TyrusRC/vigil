package cmd

import (
	"context"
	"fmt"

	"github.com/TyrusRC/vigil/internal/tools/commix"
	"github.com/TyrusRC/vigil/internal/tools/dalfox"
	"github.com/TyrusRC/vigil/internal/tools/feroxbuster"
	"github.com/TyrusRC/vigil/internal/tools/katana"
	"github.com/TyrusRC/vigil/internal/tools/nikto"
	"github.com/TyrusRC/vigil/internal/tools/nuclei"
	"github.com/TyrusRC/vigil/internal/tools/sqlmap"
	"github.com/TyrusRC/vigil/internal/tools/wpscan"
	"github.com/TyrusRC/vigil/internal/zap"
	"github.com/spf13/cobra"
)

// toolsCmd represents the tools command.
var toolsCmd = &cobra.Command{
	Use:   "tools",
	Short: "Manage security tools",
	Long:  `Manage and inspect security tools integrated with vigil.`,
}

// toolsListCmd lists all available tools.
var toolsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List available security tools",
	Long:  `List all security tools integrated with vigil and their availability status.`,
	Run:   runToolsList,
}

// toolsCheckCmd checks tool availability.
var toolsCheckCmd = &cobra.Command{
	Use:   "check",
	Short: "Check tool health and availability",
	Long:  `Run health checks on all integrated security tools.`,
	Run:   runToolsCheck,
}

func init() {
	rootCmd.AddCommand(toolsCmd)
	toolsCmd.AddCommand(toolsListCmd)
	toolsCmd.AddCommand(toolsCheckCmd)
}

type toolInfo struct {
	name        string
	version     string
	available   bool
	description string
}

func getRegisteredTools() []toolInfo {
	tools := []toolInfo{}

	// SQLMap
	s := sqlmap.New()
	tools = append(tools, toolInfo{
		name:        s.Name(),
		version:     s.Version(),
		available:   s.IsAvailable(),
		description: "Automatic SQL injection detection and exploitation",
	})

	// Nuclei (community templates / CVE / fingerprint coverage)
	n := nuclei.New()
	tools = append(tools, toolInfo{
		name:        n.Name(),
		version:     n.Version(),
		available:   n.IsAvailable(),
		description: "ProjectDiscovery Nuclei — runs community YAML templates against the target",
	})

	// Dalfox — XSS
	df := dalfox.New()
	tools = append(tools, toolInfo{
		name:        df.Name(),
		version:     df.Version(),
		available:   df.IsAvailable(),
		description: "XSS parameter analysis and scanning",
	})

	// Commix — command injection
	cx := commix.New()
	tools = append(tools, toolInfo{
		name:        cx.Name(),
		version:     cx.Version(),
		available:   cx.IsAvailable(),
		description: "Automated OS command injection detection and exploitation",
	})

	// Nikto — web server scanner
	nk := nikto.New()
	tools = append(tools, toolInfo{
		name:        nk.Name(),
		version:     nk.Version(),
		available:   nk.IsAvailable(),
		description: "Web server vulnerability scanner",
	})

	// WPScan — WordPress scanner
	wp := wpscan.New()
	tools = append(tools, toolInfo{
		name:        wp.Name(),
		version:     wp.Version(),
		available:   wp.IsAvailable(),
		description: "WordPress vulnerability scanner",
	})

	// ── Discovery tools ──

	// Feroxbuster — directory fuzzing
	fb := feroxbuster.New()
	tools = append(tools, toolInfo{
		name:        fb.Name(),
		version:     fb.Version(),
		available:   fb.IsAvailable(),
		description: "Directory and file discovery via fuzzing (thorough profile)",
	})

	// Katana — web crawler
	kt := katana.New()
	tools = append(tools, toolInfo{
		name:        kt.Name(),
		version:     kt.Version(),
		available:   kt.IsAvailable(),
		description: "Advanced web crawler with headless support (thorough profile)",
	})

	// ZAP — part of every scan
	z := toolInfo{name: "zap", description: "OWASP ZAP — part of every scan; install it with `vigil tools install zap`"}
	if _, err := zap.Find(context.Background(), zapDir); err == nil {
		z.version, z.available = zap.Version, true
	}
	tools = append(tools, z)

	return tools
}

func runToolsList(cmd *cobra.Command, args []string) {
	tools := getRegisteredTools()

	fmt.Println("Registered Security Tools:")
	fmt.Println("==========================")
	fmt.Println()

	for _, tool := range tools {
		status := "✗ Not Available"
		if tool.available {
			status = "✓ Available"
		}

		fmt.Printf("  %s\n", tool.name)
		fmt.Printf("    Status:  %s\n", status)
		if tool.version != "" {
			fmt.Printf("    Version: %s\n", tool.version)
		}
		fmt.Printf("    %s\n", tool.description)
		fmt.Println()
	}
}

func runToolsCheck(cmd *cobra.Command, args []string) {
	tools := getRegisteredTools()

	fmt.Println("Tool Health Check:")
	fmt.Println("==================")
	fmt.Println()

	allHealthy := true
	for _, tool := range tools {
		if tool.available {
			fmt.Printf("  ✓ %s (v%s) - OK\n", tool.name, tool.version)
		} else {
			fmt.Printf("  ✗ %s - Not found in PATH\n", tool.name)
			allHealthy = false
		}
	}

	fmt.Println()
	if allHealthy {
		fmt.Println("All tools are healthy and ready to use.")
	} else {
		fmt.Println("Some tools are not available. Install missing tools for full functionality.")
	}
}
