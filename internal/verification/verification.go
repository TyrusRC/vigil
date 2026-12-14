// Package verification confirms candidate findings by safely re-exercising
// them. A finding that a verifier can reproduce is upgraded to
// ConfidenceConfirmed and marked Verified, with a reproducible proof attached;
// findings a verifier cannot reproduce are left untouched (never downgraded),
// so a verifier that simply fails to reach the bug does not hide it.
//
// All verifiers are read-only: they re-issue benign, side-effect-free requests
// and inject unique non-destructive markers. This mirrors the "proof-based"
// scanning model used to drive false positives toward zero.
package verification

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"

	"github.com/TyrusRC/vigil/internal/core"
	httpx "github.com/TyrusRC/vigil/internal/http"
)

// Proof is the outcome of attempting to confirm a finding.
type Proof struct {
	// Method names the confirmation technique (e.g. "location-header").
	Method string
	// Detail is a short human-readable description of the proof.
	Detail string
	// Confirmed reports whether the finding was reproduced.
	Confirmed bool
}

// Verifier reproduces a single class of finding. Implementations must be
// read-only and must not mutate the target's state.
type Verifier interface {
	// Verify attempts to reproduce f using client. A nil proof (or one with
	// Confirmed=false) means the finding could not be confirmed.
	Verify(ctx context.Context, f *core.Finding, client *httpx.Client) (*Proof, error)
}

// Engine runs registered verifiers over findings, keyed by finding type.
type Engine struct {
	client    *httpx.Client
	verifiers map[string]Verifier
}

// Summary aggregates the outcome of a VerifyAll pass.
type Summary struct {
	// Attempted counts findings that had a matching verifier.
	Attempted int
	// Confirmed counts findings that were reproduced.
	Confirmed int
}

// NewEngine creates an Engine with the default verifiers registered.
func NewEngine(client *httpx.Client) *Engine {
	e := &Engine{
		client:    client,
		verifiers: make(map[string]Verifier),
	}
	e.Register("Open Redirect", openRedirectVerifier{})
	e.Register("Cross-Site Scripting (XSS)", reflectedXSSVerifier{})
	e.Register("Server-Side Template Injection (SSTI)", sstiVerifier{})
	e.Register("Local File Inclusion / Path Traversal", lfiVerifier{})
	e.Register("CRLF Injection", crlfVerifier{})
	e.Register("SQL Injection", sqliBooleanVerifier{})
	e.Register("SQL Injection (boolean-blind)", sqliBooleanVerifier{})
	return e
}

// Register associates a verifier with a finding type, replacing any existing
// verifier for that type.
func (e *Engine) Register(findingType string, v Verifier) {
	e.verifiers[findingType] = v
}

// Verify confirms a single finding. The boolean reports whether a verifier was
// registered for the finding's type. On a confirmed proof the finding is
// upgraded in place to ConfidenceConfirmed and marked Verified.
func (e *Engine) Verify(ctx context.Context, f *core.Finding) (*Proof, bool) {
	v, ok := e.verifiers[f.Type]
	if !ok {
		return nil, false
	}
	proof, err := v.Verify(ctx, f, e.client)
	if err != nil || proof == nil || !proof.Confirmed {
		return proof, true
	}
	applyProof(f, proof)
	return proof, true
}

// VerifyAll confirms every finding with a single round. For proof-based
// scanning with fewer false positives, use VerifyMultiRound instead.
func (e *Engine) VerifyAll(ctx context.Context, findings core.Findings) Summary {
	return e.VerifyMultiRound(ctx, findings, 1)
}

// VerifyMultiRound replays each finding `rounds` times. The confidence
// upgrade depends on how many rounds confirm:
//
//	>= 2/3 rounds → ConfidenceConfirmed
//	  1/3 rounds → ConfidenceHigh (suspected but flaky)
//	  0/3 rounds → ConfidenceLow (likely false positive; only when all rounds ran)
//
// Findings without a registered verifier are left untouched.
func (e *Engine) VerifyMultiRound(ctx context.Context, findings core.Findings, rounds int) Summary {
	if rounds < 1 {
		rounds = 1
	}
	var sum Summary
	for _, f := range findings {
		v, ok := e.verifiers[f.Type]
		if !ok {
			continue
		}
		sum.Attempted++
		confirmed, ran := 0, 0
		for r := 0; r < rounds; r++ {
			if ctx.Err() != nil {
				break
			}
			ran++
			proof, err := v.Verify(ctx, f, e.clientFor(f))
			if err == nil && proof != nil && proof.Confirmed {
				confirmed++
				if confirmed == 1 {
					applyProof(f, proof)
				}
			}
		}
		switch {
		case confirmed >= 2:
			f.Confidence = core.ConfidenceConfirmed
			f.Verified = true
			sum.Confirmed++
		case confirmed == 1:
			f.Confidence = core.ConfidenceHigh
			f.Verified = true
			sum.Confirmed++
		case confirmed == 0 && ran == rounds && rounds > 1:
			// Only a full set of failed rounds is evidence of a false positive;
			// rounds skipped because the context ended prove nothing.
			f.Confidence = core.ConfidenceLow
		}
	}
	return sum
}

// applyProof upgrades a finding once it has been reproduced.
func applyProof(f *core.Finding, proof *Proof) {
	f.Verified = true
	f.Confidence = core.ConfidenceConfirmed
	if f.Metadata == nil {
		f.Metadata = make(map[string]interface{})
	}
	f.Metadata["verification"] = proof.Method
	if proof.Detail != "" {
		if f.Evidence != "" {
			f.Evidence += "\n"
		}
		f.Evidence += "verified: " + proof.Detail
	}
}

// marker returns a short, unique, URL-safe token for use in verification
// payloads so reflections can be attributed unambiguously.
func marker() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "vigilverify"
	}
	return "vigil" + hex.EncodeToString(b)
}

// requestMethod returns the HTTP method recorded on a finding, defaulting to
// GET when none was captured.
func requestMethod(f *core.Finding) string {
	if f.Metadata != nil {
		if m, ok := f.Metadata["method"].(string); ok && m != "" {
			return strings.ToUpper(m)
		}
	}
	return "GET"
}

// clientFor returns a client that sends the finding's parameter the way the
// scanner did, including the sibling fields the page needs to react at all.
func (e *Engine) clientFor(f *core.Finding) *httpx.Client {
	pc, ok := f.Metadata[core.ParamContextKey].(core.ParamContext)
	if !ok {
		return e.client
	}
	return e.client.ForParam(pc.Param).WithSiblings(pc.Siblings)
}
