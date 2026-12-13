package wstg

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// currentIDs is the set of test IDs in the current OWASP WSTG (the chapter
// renumbering moved INPV to INJT and added APIT). Source: the security
// standards checklist catalog (catalog/wstg.json, WSTG master 2026-11-12).
var currentIDs = map[string]bool{
	"WSTG-APIT-01": true,
	"WSTG-APIT-02": true,
	"WSTG-APIT-03": true,
	"WSTG-APIT-04": true,
	"WSTG-APIT-99": true,
	"WSTG-ATHN-01": true,
	"WSTG-ATHN-02": true,
	"WSTG-ATHN-03": true,
	"WSTG-ATHN-04": true,
	"WSTG-ATHN-05": true,
	"WSTG-ATHN-06": true,
	"WSTG-ATHN-07": true,
	"WSTG-ATHN-08": true,
	"WSTG-ATHN-09": true,
	"WSTG-ATHN-10": true,
	"WSTG-ATHN-11": true,
	"WSTG-ATHN-12": true,
	"WSTG-ATHZ-01": true,
	"WSTG-ATHZ-02": true,
	"WSTG-ATHZ-03": true,
	"WSTG-ATHZ-04": true,
	"WSTG-ATHZ-05": true,
	"WSTG-BUSL-01": true,
	"WSTG-BUSL-02": true,
	"WSTG-BUSL-03": true,
	"WSTG-BUSL-04": true,
	"WSTG-BUSL-05": true,
	"WSTG-BUSL-06": true,
	"WSTG-BUSL-07": true,
	"WSTG-BUSL-08": true,
	"WSTG-BUSL-09": true,
	"WSTG-BUSL-10": true,
	"WSTG-CLNT-01": true,
	"WSTG-CLNT-02": true,
	"WSTG-CLNT-03": true,
	"WSTG-CLNT-04": true,
	"WSTG-CLNT-05": true,
	"WSTG-CLNT-06": true,
	"WSTG-CLNT-07": true,
	"WSTG-CLNT-08": true,
	"WSTG-CLNT-09": true,
	"WSTG-CLNT-10": true,
	"WSTG-CLNT-11": true,
	"WSTG-CLNT-12": true,
	"WSTG-CLNT-13": true,
	"WSTG-CLNT-14": true,
	"WSTG-CLNT-15": true,
	"WSTG-CLNT-16": true,
	"WSTG-CONF-01": true,
	"WSTG-CONF-02": true,
	"WSTG-CONF-03": true,
	"WSTG-CONF-04": true,
	"WSTG-CONF-05": true,
	"WSTG-CONF-06": true,
	"WSTG-CONF-07": true,
	"WSTG-CONF-08": true,
	"WSTG-CONF-09": true,
	"WSTG-CONF-10": true,
	"WSTG-CONF-11": true,
	"WSTG-CONF-12": true,
	"WSTG-CONF-13": true,
	"WSTG-CONF-14": true,
	"WSTG-CONF-15": true,
	"WSTG-CRYP-01": true,
	"WSTG-CRYP-02": true,
	"WSTG-CRYP-03": true,
	"WSTG-CRYP-04": true,
	"WSTG-ERRH-01": true,
	"WSTG-ERRH-02": true,
	"WSTG-IDNT-01": true,
	"WSTG-IDNT-02": true,
	"WSTG-IDNT-03": true,
	"WSTG-IDNT-04": true,
	"WSTG-IDNT-05": true,
	"WSTG-INFO-01": true,
	"WSTG-INFO-02": true,
	"WSTG-INFO-03": true,
	"WSTG-INFO-04": true,
	"WSTG-INFO-05": true,
	"WSTG-INFO-06": true,
	"WSTG-INFO-07": true,
	"WSTG-INFO-08": true,
	"WSTG-INFO-09": true,
	"WSTG-INFO-10": true,
	"WSTG-INJT-01": true,
	"WSTG-INJT-02": true,
	"WSTG-INJT-03": true,
	"WSTG-INJT-04": true,
	"WSTG-INJT-05": true,
	"WSTG-INJT-06": true,
	"WSTG-INJT-07": true,
	"WSTG-INJT-08": true,
	"WSTG-INJT-09": true,
	"WSTG-INJT-10": true,
	"WSTG-INJT-11": true,
	"WSTG-INJT-12": true,
	"WSTG-INJT-13": true,
	"WSTG-INJT-14": true,
	"WSTG-INJT-15": true,
	"WSTG-INJT-16": true,
	"WSTG-INJT-17": true,
	"WSTG-INJT-18": true,
	"WSTG-INJT-19": true,
	"WSTG-INJT-20": true,
	"WSTG-INJT-21": true,
	"WSTG-INJT-22": true,
	"WSTG-INJT-23": true,
	"WSTG-SESS-01": true,
	"WSTG-SESS-02": true,
	"WSTG-SESS-03": true,
	"WSTG-SESS-04": true,
	"WSTG-SESS-05": true,
	"WSTG-SESS-06": true,
	"WSTG-SESS-07": true,
	"WSTG-SESS-08": true,
	"WSTG-SESS-09": true,
	"WSTG-SESS-10": true,
	"WSTG-SESS-11": true,
	"WSTG-WASM-01": true,
}

var wstgRef = regexp.MustCompile(`WSTG-[A-Z]+-[0-9]+`)

// legacyIDs are IDs still emitted that are not in the current catalog. Keep this
// list empty: add an ID here only with a comment saying why it is intentional.
var legacyIDs = map[string]bool{}

// TestEmittedWSTGIDsAreCurrent guards against detectors tagging findings with
// stale or invented WSTG IDs, which silently corrupts reports and compliance.
func TestEmittedWSTGIDsAreCurrent(t *testing.T) {
	root := filepath.Join("..", "..", "..", "internal")
	bad := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		for _, id := range wstgRef.FindAllString(string(data), -1) {
			if !currentIDs[id] && !legacyIDs[id] {
				bad[id] = append(bad[id], path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(bad))
	for id := range bad {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		files := bad[id]
		if len(files) > 3 {
			files = files[:3]
		}
		t.Errorf("%s is not in the current WSTG catalog (e.g. %s)", id, strings.Join(files, ", "))
	}
}
