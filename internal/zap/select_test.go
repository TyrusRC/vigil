package zap

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	vigilhttp "github.com/TyrusRC/vigil/internal/http"
)

// A Cookie header the operator configured must survive the cookies ZAP sends.
func TestProxy_OperatorCookieHeaderWins(t *testing.T) {
	for name, client := range map[string]*vigilhttp.Client{
		"static header": vigilhttp.NewClient().WithCookies("session=flag").WithHeaders(map[string]string{"cookie": "session=mine"}),
		"live header": vigilhttp.NewClient().WithHeaders(map[string]string{"Cookie": "session=old"}).
			WithHeaderSource(func() map[string]string { return map[string]string{"COOKIE": "session=mine"} }),
	} {
		t.Run(name, func(t *testing.T) {
			tg := newTarget(t, false)
			p := startProxy(t, ProxyConfig{Client: client, Targets: []string{tg.URL}})
			req, _ := http.NewRequest("GET", tg.URL+"/", nil)
			req.Header.Set("Cookie", "session=visitor; theme=dark")
			resp, err := through(p, p.password).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if got := tg.reqs[0].Header.Get("Cookie"); got != "session=mine; theme=dark" {
				t.Errorf("Cookie = %q", got)
			}
		})
	}
}

func TestSettings_SelectFollowsTheChoiceOfClasses(t *testing.T) {
	s := &Settings{}
	notes := s.Select([]string{"sqli", "cors", "tls"}, nil, nil)
	if slices.Contains(s.rules(), "40018") || !slices.Contains(s.rules(), "40012") || !slices.Contains(s.passiveOff(), "10098") || slices.Contains(s.passiveOff(), "40018") {
		t.Errorf("skip: rules %v, passive off %v", s.rules(), s.passiveOff())
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "tls") {
		t.Errorf("notes %q", notes)
	}
	s = &Settings{SubmitForms: true}
	if notes := s.Select(nil, []string{"sqli"}, nil); s.Passive || !slices.Equal(s.rules(), []string{"40018"}) || len(notes) != 0 {
		t.Errorf("only sqli: passive %v, rules %v, notes %q", s.Passive, s.rules(), notes)
	}
	s = &Settings{}
	if notes := s.Select(nil, []string{"jwt"}, nil); !s.Passive || len(notes) != 1 {
		t.Errorf("only jwt: passive %v, notes %q", s.Passive, notes)
	}
	s = &Settings{}
	if notes := s.Select(nil, nil, []string{"id"}); !s.Passive || len(notes) != 1 {
		t.Errorf("params: passive %v, notes %q", s.Passive, notes)
	}
}

// A scan that fails half way still hands over what ZAP found.
func TestConclude_KeepsFindingsWhenTheScanFails(t *testing.T) {
	zapAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "alert/view/alerts") {
			_, _ = io.WriteString(w, `{"alerts":[{"pluginId":"40018","alert":"SQL Injection","risk":"High","confidence":"Low","url":"http://a.test/?id=1","param":"id"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	defer zapAPI.Close()
	s := &session{
		api:    &api{base: zapAPI.URL + "/", http: zapAPI.Client()},
		exited: make(chan struct{}),
		hide:   func(b []byte) []byte { return b },
	}
	p := startProxy(t, ProxyConfig{Targets: []string{"http://127.0.0.1:1/"}})
	broken := errors.New("spider broke")
	result, err := s.conclude(t.Context(), context.Background(), broken, p, &strings.Builder{})
	if !errors.Is(err, broken) || result == nil || len(result.Findings) != 1 {
		t.Fatalf("result %+v, err %v", result, err)
	}
}
