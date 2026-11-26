package ipp

import (
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
)

var (
	cupsAuthMu       sync.RWMutex
	cupsAuthUsername string
	cupsAuthPassword string
)

// SetBasicAuth sets runtime HTTP Basic Auth credentials for outbound CUPS requests.
// Trims username; if empty, clears both username and password.
func SetBasicAuth(username, password string) {
	u := strings.TrimSpace(username)
	cupsAuthMu.Lock()
	defer cupsAuthMu.Unlock()
	if u == "" {
		cupsAuthUsername = ""
		cupsAuthPassword = ""
		return
	}
	cupsAuthUsername = u
	cupsAuthPassword = password
}

// cupsBasicAuth returns the active CUPS Basic Auth credentials.
// Runtime settings take precedence over CUPS_USER / CUPS_PASSWORD env vars.
func cupsBasicAuth() (username, password string, ok bool) {
	cupsAuthMu.RLock()
	u := cupsAuthUsername
	p := cupsAuthPassword
	cupsAuthMu.RUnlock()
	if u != "" {
		return u, p, true
	}
	if envUser := strings.TrimSpace(os.Getenv("CUPS_USER")); envUser != "" {
		return envUser, os.Getenv("CUPS_PASSWORD"), true
	}
	return "", "", false
}

// cupsAuthAllowedHostname restricts Basic Auth injection to the configured CUPS_HOST
// hostname when CUPS_SOCKET_PATH is not set, preventing credential leaks to other hosts.
func cupsAuthAllowedHostname() string {
	socketPath, err := cupsSocketPath()
	if err != nil || socketPath != "" {
		return ""
	}
	cupsHost := strings.TrimSpace(os.Getenv("CUPS_HOST"))
	if cupsHost == "" {
		return ""
	}
	hostPort, err := cupsHostPort(cupsHost)
	if err != nil {
		return ""
	}
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return hostPort
	}
	return host
}

type basicAuthTransport struct {
	base            http.RoundTripper
	username        string
	password        string
	allowedHostname string
}

func (t *basicAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") == "" && (t.allowedHostname == "" || strings.EqualFold(req.URL.Hostname(), t.allowedHostname)) {
		clone := req.Clone(req.Context())
		clone.SetBasicAuth(t.username, t.password)
		return t.base.RoundTrip(clone)
	}
	return t.base.RoundTrip(req)
}
