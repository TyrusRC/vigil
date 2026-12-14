package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// useTestSigningKey swaps the embedded release public key for a throwaway
// one generated for this test, and returns the matching private key so the
// test can sign its own fake checksums.txt. Restored via t.Cleanup so tests
// never share key material or leak the real production key path.
func useTestSigningKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	orig := releasePublicKeyHex
	releasePublicKeyHex = hex.EncodeToString(pub)
	t.Cleanup(func() { releasePublicKeyHex = orig })
	return priv
}

func signBase64(priv ed25519.PrivateKey, data []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)) + "\n"
}

func TestIsNewer(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        bool
	}{
		{"v1.2.3", "v1.2.4", true},
		{"1.2.3", "v1.10.0", true},
		{"v1.2.3", "v1.2.3", false},
		{"v2.0.0", "v1.9.9", false},
		{"dev", "v9.0.0", false},
		{"v1.0.0", "garbage", false},
		{"v1.0.0-rc1", "v1.0.1", true},
	}
	for _, c := range cases {
		if got := IsNewer(c.cur, c.latest); got != c.want {
			t.Errorf("IsNewer(%q,%q)=%v want %v", c.cur, c.latest, got, c.want)
		}
	}
}

func TestAssetName(t *testing.T) {
	if got := AssetName("linux", "amd64"); got != "vigil-linux-amd64" {
		t.Error(got)
	}
	if got := AssetName("windows", "arm64"); got != "vigil-windows-arm64.exe" {
		t.Error(got)
	}
}

func TestCheckDownloadURL(t *testing.T) {
	if err := checkDownloadURL("https://github.com/a/b"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"http://github.com/a", "https://evil.example/a", "file:///etc/passwd"} {
		if checkDownloadURL(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// releaseServer serves a fake release whose binary is payload and whose
// checksum listing claims listedSum, signed with a throwaway test key (see
// useTestSigningKey, called by this helper so every caller gets a valid
// signature unless it asks for a tampered one with a nil priv).
func releaseServer(t *testing.T, payload []byte, listedSum string) (*httptest.Server, *Release) {
	t.Helper()
	priv := useTestSigningKey(t)
	name := AssetName("linux", "amd64")
	listing := fmt.Sprintf("%s  %s\n", listedSum, name)
	mux := http.NewServeMux()
	mux.HandleFunc("/bin", func(w http.ResponseWriter, _ *http.Request) { w.Write(payload) })
	mux.HandleFunc("/sums", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, listing) })
	mux.HandleFunc("/sums.sig", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, signBase64(priv, []byte(listing)))
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv, &Release{Tag: "v9.9.9", Assets: []Asset{
		{Name: name, URL: srv.URL + "/bin"},
		{Name: checksumsAsset, URL: srv.URL + "/sums"},
		{Name: checksumsSigAsset, URL: srv.URL + "/sums.sig"},
	}}
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestDownloadVerifiesChecksum(t *testing.T) {
	payload := []byte("new-binary")
	srv, rel := releaseServer(t, payload, sha(payload))
	host := mustHost(t, srv.URL)
	c := Client{HTTP: srv.Client()}

	got, err := c.download(context.Background(), rel, "linux", "amd64", []string{host})
	if err != nil || string(got) != "new-binary" {
		t.Fatalf("download: %q %v", got, err)
	}

	srv2, rel2 := releaseServer(t, payload, sha([]byte("something else")))
	c2 := Client{HTTP: srv2.Client()}
	if _, err := c2.download(context.Background(), rel2, "linux", "amd64", []string{mustHost(t, srv2.URL)}); err == nil {
		t.Fatal("checksum mismatch accepted")
	}
}

func TestDownloadRefusesUntrustedHost(t *testing.T) {
	payload := []byte("x")
	srv, rel := releaseServer(t, payload, sha(payload))
	c := Client{HTTP: srv.Client()}
	// 127.0.0.1 is not in the allowlist and no extra host is granted.
	if _, err := c.download(context.Background(), rel, "linux", "amd64", nil); err == nil {
		t.Fatal("untrusted host accepted")
	}
}

func TestDownloadRequiresChecksumsAsset(t *testing.T) {
	rel := &Release{Tag: "v1.0.0", Assets: []Asset{{Name: AssetName("linux", "amd64"), URL: "https://github.com/x"}}}
	if _, err := (Client{}).download(context.Background(), rel, "linux", "amd64", nil); err == nil {
		t.Fatal("update without checksums accepted")
	}
}

func TestDownloadRequiresSignatureAsset(t *testing.T) {
	useTestSigningKey(t)
	name := AssetName("linux", "amd64")
	mux := http.NewServeMux()
	mux.HandleFunc("/bin", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("x")) })
	mux.HandleFunc("/sums", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, "%s  %s\n", sha([]byte("x")), name) })
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	rel := &Release{Tag: "v1.0.0", Assets: []Asset{
		{Name: name, URL: srv.URL + "/bin"},
		{Name: checksumsAsset, URL: srv.URL + "/sums"},
	}}
	if _, err := (Client{HTTP: srv.Client()}).download(context.Background(), rel, "linux", "amd64", []string{mustHost(t, srv.URL)}); err == nil {
		t.Fatal("update without a checksums signature accepted")
	}
}

// A release whose checksums.txt matches the binary but was not signed by the
// embedded key — the shape of a release published by someone with repo/CI
// access but not the signing key — must be refused.
func TestDownloadRejectsWrongSignature(t *testing.T) {
	useTestSigningKey(t) // sets the embedded key; this test signs with a different one
	_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("new-binary")
	name := AssetName("linux", "amd64")
	listing := fmt.Sprintf("%s  %s\n", sha(payload), name)
	mux := http.NewServeMux()
	mux.HandleFunc("/bin", func(w http.ResponseWriter, _ *http.Request) { w.Write(payload) })
	mux.HandleFunc("/sums", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, listing) })
	mux.HandleFunc("/sums.sig", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, signBase64(wrongPriv, []byte(listing)))
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	rel := &Release{Tag: "v9.9.9", Assets: []Asset{
		{Name: name, URL: srv.URL + "/bin"},
		{Name: checksumsAsset, URL: srv.URL + "/sums"},
		{Name: checksumsSigAsset, URL: srv.URL + "/sums.sig"},
	}}
	if _, err := (Client{HTTP: srv.Client()}).download(context.Background(), rel, "linux", "amd64", []string{mustHost(t, srv.URL)}); err == nil {
		t.Fatal("checksums.txt signed by the wrong key was accepted")
	}
}

func TestVerifyChecksumsSignatureRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	orig := releasePublicKeyHex
	releasePublicKeyHex = hex.EncodeToString(pub)
	defer func() { releasePublicKeyHex = orig }()

	listing := []byte("deadbeef  vigil-linux-amd64\n")
	sig := []byte(signBase64(priv, listing))
	if err := verifyChecksumsSignature(listing, sig); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := verifyChecksumsSignature([]byte("tampered\n"), sig); err == nil {
		t.Fatal("signature verified against a different listing")
	}
	if err := verifyChecksumsSignature(listing, []byte("not-base64!!!")); err == nil {
		t.Fatal("malformed signature accepted")
	}
}

func TestReplaceKeepsExecutable(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "vigil")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Replace(exe, []byte("new")); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(exe)
	info, _ := os.Stat(exe)
	if string(got) != "new" || info.Mode().Perm()&0o100 == 0 {
		t.Errorf("content=%q mode=%v", got, info.Mode())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
}

func TestLatestHandlesNotFound(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	if _, err := (Client{APIBase: srv.URL}).Latest(context.Background()); err == nil {
		t.Fatal("want error for 404")
	}
}

func TestNoticeUsesCacheWithinInterval(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		json.NewEncoder(w).Encode(Release{Tag: "v2.0.0"})
	}))
	defer srv.Close()
	n := NewNotice(t.TempDir(), "v1.0.0")
	n.client = Client{APIBase: srv.URL}

	if got := n.Check(context.Background()); got != "v2.0.0" {
		t.Fatalf("first check = %q", got)
	}
	if got := n.Check(context.Background()); got != "v2.0.0" || calls != 1 {
		t.Fatalf("second check = %q after %d calls (want cached)", got, calls)
	}
	n.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	n.Check(context.Background())
	if calls != 2 {
		t.Errorf("stale cache not refreshed, calls=%d", calls)
	}
}

func TestNoticeSilentForDevBuild(t *testing.T) {
	if got := NewNotice(t.TempDir(), "dev").Check(context.Background()); got != "" {
		t.Errorf("dev build got notice %q", got)
	}
}

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Hostname()
}

func TestByTagRejectsMalformedVersions(t *testing.T) {
	for _, bad := range []string{"", "latest", "v1.2", "../x", "v1.2.3/../../x", "v1.2.3?x=1"} {
		if _, err := (Client{APIBase: "http://127.0.0.1:1"}).ByTag(context.Background(), bad); err == nil || !strings.Contains(err.Error(), "invalid version") {
			t.Errorf("%q: want invalid-version error, got %v", bad, err)
		}
	}
}

func TestByTagFetchesNormalisedTag(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		json.NewEncoder(w).Encode(Release{Tag: "v1.2.3"})
	}))
	defer srv.Close()
	rel, err := (Client{APIBase: srv.URL}).ByTag(context.Background(), "1.2.3")
	if err != nil || rel.Tag != "v1.2.3" || path != "/repos/"+Repo+"/releases/tags/v1.2.3" {
		t.Fatalf("rel=%+v err=%v path=%q", rel, err, path)
	}
}

func TestSettingsRoundTripAndDefaults(t *testing.T) {
	dir := t.TempDir()
	if LoadSettings(dir).Auto {
		t.Fatal("auto must default to off")
	}
	if err := SaveSettings(dir, Settings{Auto: true}); err != nil {
		t.Fatal(err)
	}
	if !LoadSettings(dir).Auto {
		t.Fatal("setting not persisted")
	}
}

// TestEmbeddedPublicKeyMatchesSigningSecret is a manual safety net against a
// transcription error between the generated public key and the embedded
// constant (exactly the class of bug a hex-digit typo would be). It only
// runs when VIGIL_RELEASE_SIGNING_KEY is set in the environment, which it
// never is in ordinary `go test` runs or CI — only when a maintainer runs it
// by hand right after rotating the key, with the real seed in the shell.
func TestEmbeddedPublicKeyMatchesSigningSecret(t *testing.T) {
	seedB64 := os.Getenv("VIGIL_RELEASE_SIGNING_KEY")
	if seedB64 == "" {
		t.Skip("VIGIL_RELEASE_SIGNING_KEY not set; this check only runs manually after a key rotation")
	}
	seed, err := base64.StdEncoding.DecodeString(seedB64)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("VIGIL_RELEASE_SIGNING_KEY is not a valid %d-byte base64 seed", ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	listing := []byte("embedded-key cross-check\n")
	sig := []byte(signBase64(priv, listing))
	if err := verifyChecksumsSignature(listing, sig); err != nil {
		t.Fatalf("the embedded releasePublicKeyHex does NOT match VIGIL_RELEASE_SIGNING_KEY: %v", err)
	}
}
