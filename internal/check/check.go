// Package check tests whether a TLS server negotiates hybrid post-quantum
// key exchange (X25519MLKEM768).
package check

import (
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"time"
)

// Result is the outcome of checking one host.
type Result struct {
	Host       string `json:"host"`
	PQ         bool   `json:"post_quantum"`
	Group      string `json:"group,omitempty"`
	TLSVersion string `json:"tls_version,omitempty"`
	Advice     string `json:"advice,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Options controls how a host is checked.
type Options struct {
	Timeout  time.Duration
	Insecure bool // skip certificate verification (testing only)
}

// Normalize adds :443 when no port is given and strips a URL scheme or path.
func Normalize(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimPrefix(h, "http://")
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if _, _, err := net.SplitHostPort(h); err != nil {
		h = net.JoinHostPort(strings.Trim(h, "[]"), "443")
	}
	return h
}

func dial(addr string, cfg *tls.Config, timeout time.Duration) (tls.ConnectionState, error) {
	d := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.ConnectionState(), nil
}

// Host checks one server. It first offers only X25519MLKEM768; if the server
// refuses, it reconnects with Go's defaults to report what it does negotiate.
func Host(host string, o Options) Result {
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Second
	}
	addr := Normalize(host)
	name, _, _ := net.SplitHostPort(addr)
	r := Result{Host: addr}

	pq := &tls.Config{
		ServerName:         name,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		InsecureSkipVerify: o.Insecure,
	}
	st, err := dial(addr, pq, o.Timeout)
	if err == nil {
		r.PQ = st.CurveID == tls.X25519MLKEM768
		r.Group = st.CurveID.String()
		r.TLSVersion = tls.VersionName(st.Version)
		if r.PQ {
			return r
		}
	}

	classic := &tls.Config{ServerName: name, InsecureSkipVerify: o.Insecure}
	st2, err2 := dial(addr, classic, o.Timeout)
	if err2 != nil {
		r.Error = err2.Error()
		var ne net.Error
		if errors.As(err2, &ne) && ne.Timeout() {
			r.Error = "timed out connecting to " + addr
		}
		return r
	}
	r.TLSVersion = tls.VersionName(st2.Version)
	r.Group = st2.CurveID.String()
	if st2.Version < tls.VersionTLS13 {
		r.Advice = "Server is capped below TLS 1.3. Enable TLS 1.3, then add X25519MLKEM768 to its group list."
	} else {
		r.Advice = "Server speaks TLS 1.3 but refuses X25519MLKEM768. Upgrade its TLS library (OpenSSL 3.5+, Go 1.24+) and make sure any curve/group list includes X25519MLKEM768. Paste the config into Qready at https://rayanban-bit.github.io/pqe/ for the exact fix."
	}
	return r
}
