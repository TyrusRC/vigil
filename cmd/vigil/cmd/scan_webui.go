// scan_webui.go — Web UI setup for `vigil scan`. Extracted from scan_run.go
// to keep runScan focused on scan orchestration: this file owns the live
// findings state, the HTTP routes, and the capture proxy wiring.
package cmd

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/TyrusRC/vigil/internal/capture"
	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/scanstore"
	"github.com/TyrusRC/vigil/internal/webui"
)

// liveState holds the mutable state the Web UI serves while a scan runs.
// Every method is safe for concurrent use.
type liveState struct {
	mu       sync.Mutex
	findings []*core.Finding
	status   string
}

func newLiveState() *liveState { return &liveState{status: "running"} }

func (l *liveState) Append(f *core.Finding) {
	l.mu.Lock()
	l.findings = append(l.findings, f)
	l.mu.Unlock()
}

func (l *liveState) Replace(fs []*core.Finding) {
	l.mu.Lock()
	l.findings = fs
	l.mu.Unlock()
}

func (l *liveState) Clear() {
	l.mu.Lock()
	l.findings = nil
	l.mu.Unlock()
}

func (l *liveState) SetStatus(s string) {
	l.mu.Lock()
	l.status = s
	l.mu.Unlock()
}

func (l *liveState) Status() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.status
}

// FindByID returns the live finding with the given id, or nil.
func (l *liveState) FindByID(id string) *core.Finding {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, f := range l.findings {
		if f.ID == id {
			return f
		}
	}
	return nil
}

// Remove drops the finding with the given id from the live set. Returns the
// remaining count and whether anything was removed.
func (l *liveState) Remove(id string) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.findings[:0:0]
	removed := false
	for _, f := range l.findings {
		if f.ID == id {
			removed = true
			continue
		}
		kept = append(kept, f)
	}
	l.findings = kept
	return len(l.findings), removed
}

// Deduped returns a deduplicated snapshot of the live findings.
func (l *liveState) Deduped() core.Findings {
	l.mu.Lock()
	defer l.mu.Unlock()
	return core.Findings(append([]*core.Finding(nil), l.findings...)).Deduplicate()
}

// webUIDeps bundles what startWebUI needs from runScan.
type webUIDeps struct {
	targets        []string
	scanDir        string
	scanDirIsTemp  bool
	store          *scanstore.Store
	scanID         string
	fpDatabasePath string
	proxy          string
	captureTraffic bool
	uiPort         int
}

// startWebUI brings up the dashboard server and returns the live state and
// event bus so the rest of the scan can stream findings and swap the final
// result in. Returns (nil, nil) when the UI could not be initialised; the
// caller can still run the scan headlessly.
func startWebUI(deps webUIDeps) (*liveState, *webui.EventBus) {
	uiHandler, uiErr := webui.Handler()
	if uiErr != nil {
		return nil, nil
	}

	state := newLiveState()
	bus := webui.NewEventBus()
	mux := http.NewServeMux()

	mux.HandleFunc("/api/events", bus.SSEHandler())
	mux.HandleFunc("/api/target", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		target := ""
		if len(deps.targets) > 0 {
			target = deps.targets[0]
		}
		fmt.Fprintf(w, `{"target":%q,"status":%q}`, target, state.Status())
	})
	mux.HandleFunc("/api/findings", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		data, _ := json.Marshal(state.Deduped())
		if data == nil {
			data = []byte("[]")
		}
		w.Write(data)
	})

	// Triage feedback — marks a finding false-positive in the FP database so a
	// future scan with --fp-database downgrades the same (type,url,param).
	// Writes to --fp-database when set, else .vigil-fp.json.
	fpPath := deps.fpDatabasePath
	if fpPath == "" {
		fpPath = ".vigil-fp.json"
	}
	var fpMu sync.Mutex
	mux.HandleFunc("/api/fp", fpMarkHandler(fpPath, &fpMu, state.FindByID))

	// Capture proxy — records full req/res for the Traffic view. Opt-in: routes
	// external tools through it by setting HTTP(S)_PROXY, which conflicts with a
	// user --proxy (Burp) so we refuse both. The Store is always created so
	// /api/history returns [] when off.
	captureProxy := capture.New("")
	if deps.captureTraffic {
		if deps.proxy != "" {
			fmt.Fprintln(os.Stderr, "[!] --capture ignored: --proxy is set (cannot route external tools through two proxies)")
		} else if addr, err := captureProxy.Start(0); err == nil {
			os.Setenv("HTTP_PROXY", "http://"+addr)
			os.Setenv("HTTPS_PROXY", "http://"+addr)
		} else {
			fmt.Fprintf(os.Stderr, "[!] --capture proxy failed to start: %v\n", err)
		}
	}
	mux.HandleFunc("/api/history", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		data, _ := json.Marshal(captureProxy.Store.All())
		w.Write(data)
	})
	mux.HandleFunc("/api/history/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var id int64
		fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/api/history/"), "%d", &id)
		entry := captureProxy.Store.Get(id)
		if entry == nil {
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
			return
		}
		data, _ := json.Marshal(entry)
		w.Write(data)
	})

	// DELETE /api/findings/{id} — triage a finding out of the dashboard for
	// this session. To suppress on future scans, mark it a false positive.
	mux.HandleFunc("/api/findings/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodDelete {
			http.Error(w, `{"error":"DELETE required"}`, http.StatusMethodNotAllowed)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/findings/")
		remaining, ok := state.Remove(id)
		if !ok {
			http.Error(w, `{"error":"finding not found"}`, http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `{"ok":true,"remaining":%d}`, remaining)
	})

	// DELETE /api/output — clear findings and remove this scan's stored record
	// plus any output files vigil wrote. Never touches the caller's own
	// --output-dir.
	mux.HandleFunc("/api/output", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodDelete {
			http.Error(w, `{"error":"DELETE required"}`, http.StatusMethodNotAllowed)
			return
		}
		state.Clear()
		removed := deleteScanOutput(deps.scanDir, deps.scanDirIsTemp)
		if deleted, derr := deps.store.DeleteScan(deps.scanID); derr != nil {
			fmt.Fprintf(os.Stderr, "[!] delete stored scan: %v\n", derr)
		} else if deleted {
			removed++
		}
		fmt.Fprintf(w, `{"ok":true,"files_removed":%d}`, removed)
	})

	// SPA catch-all last.
	mux.Handle("/", uiHandler)

	ln, uiURL, listenErr := webui.LaunchServer(mux, deps.uiPort)
	if listenErr != nil {
		fmt.Fprintf(os.Stderr, "[!] Web UI failed: %v (scan continues without UI)\n", listenErr)
		return state, bus
	}
	go func() {
		if err := http.Serve(ln, mux); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Web UI server error: %v\n", err)
		}
	}()
	fmt.Fprintf(os.Stderr, "  Web UI: %s\n\n", uiURL)
	webui.OpenBrowser(uiURL)
	return state, bus
}
