package nuclei

import (
	"slices"
	"testing"

	"github.com/TyrusRC/vigil/internal/tools"
)

func TestBuildArgs_Interactsh(t *testing.T) {
	req := &tools.ToolRequest{Target: "http://127.0.0.1"}

	n := (&Nuclei{}).WithOptions(Options{InteractshURL: "https://oob.example.com"})
	args := n.BuildArgs(req)
	if !slices.Contains(args, "-interactsh-server") || !slices.Contains(args, "https://oob.example.com") {
		t.Errorf("args = %v", args)
	}

	n = (&Nuclei{}).WithOptions(Options{InteractshURL: "https://oob.example.com", NoInteractsh: true})
	args = n.BuildArgs(req)
	if !slices.Contains(args, "-no-interactsh") || slices.Contains(args, "-interactsh-server") {
		t.Errorf("args = %v", args)
	}
}
