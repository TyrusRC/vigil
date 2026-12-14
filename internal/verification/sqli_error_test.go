package verification

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/core"
	httpx "github.com/TyrusRC/vigil/internal/http"
)

// The page only reacts when its Submit button is sent along, as DVWA does; the
// verifier must replay the finding with the same sibling fields.
func TestVerifyConfirmsErrorBasedSQLiWithSiblingFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("Submit") == "" {
			fmt.Fprint(w, "<html>empty form</html>")
			return
		}
		if strings.ContainsAny(r.URL.Query().Get("id"), `'"`) {
			fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
			return
		}
		fmt.Fprint(w, "<html>ID: 1 First name: admin</html>")
	}))
	defer srv.Close()

	f := core.NewFinding("SQL Injection", core.SeverityCritical)
	f.URL = srv.URL + "/sqli/"
	f.Parameter = "id"
	f.Metadata = map[string]interface{}{core.ParamContextKey: core.ParamContext{
		Param:    core.Parameter{Name: "id", Location: "query", Value: "1"},
		Siblings: []core.Parameter{{Name: "Submit", Location: "query", Value: "Submit", Fixed: true}},
	}}

	engine := NewEngine(httpx.NewClient())
	sum := engine.VerifyMultiRound(context.Background(), core.Findings{f}, 2)
	if sum.Confirmed != 1 || f.Confidence != core.ConfidenceConfirmed {
		t.Fatalf("want confirmed, got summary=%+v confidence=%s", sum, f.Confidence)
	}
}
