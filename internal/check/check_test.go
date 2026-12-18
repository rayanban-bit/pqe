package check

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func server(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	s.TLS = cfg
	s.StartTLS()
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "https://")
}

func TestPQServer(t *testing.T) {
	addr := server(t, &tls.Config{})
	r := Host(addr, Options{Insecure: true})
	if !r.PQ || r.Group != "X25519MLKEM768" || r.Error != "" {
		t.Fatalf("want PQ, got %+v", r)
	}
}

func TestClassicOnlyServer(t *testing.T) {
	addr := server(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
	r := Host(addr, Options{Insecure: true})
	if r.PQ || r.Group != "X25519" || r.Advice == "" {
		t.Fatalf("want classic X25519 with advice, got %+v", r)
	}
}

func TestTLS12Server(t *testing.T) {
	addr := server(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	r := Host(addr, Options{Insecure: true})
	if r.PQ || r.TLSVersion != "TLS 1.2" || !strings.Contains(r.Advice, "TLS 1.3") {
		t.Fatalf("want TLS 1.2 advice, got %+v", r)
	}
}

func TestUnreachable(t *testing.T) {
	r := Host("127.0.0.1:1", Options{Insecure: true})
	if r.Error == "" {
		t.Fatalf("want error, got %+v", r)
	}
}

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"example.com":              "example.com:443",
		"https://example.com/path": "example.com:443",
		"example.com:8443":         "example.com:8443",
		"[::1]":                    "[::1]:443",
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}
