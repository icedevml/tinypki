package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	proxyHeader   = "X-TinyPKI-Proxy"
	sessionCookie = "__Host-tinypki-enrollment"

	maxRequestBody = 64 << 10
	maxAnswer      = 4 << 20
	maxDocument    = 64 << 20 // a CRL with more than a million certificates
	maxQuery       = 16 << 10
	timeout        = time.Minute

	noContent  = "default-src 'none'; frame-ancestors 'none'"
	refusalCSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
)

type config struct {
	webappURL, adminURL                    string
	webappToken, portalToken, gatewayToken string
}

type server struct {
	config
	portal, gateway map[string]map[string]endpoint // path, method
	files           *files
	documents       map[string]*document // by path
	// apart, so that a flood of requests to the portal leaves connections for the services
	portalClient, gatewayClient *http.Client
}

func newClient(connections int) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			MaxConnsPerHost:     connections,
			MaxIdleConnsPerHost: connections,
			// shorter than the webapp's 5 seconds, so that it never closes a connection that is about to be used
			IdleConnTimeout:        3 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
			DisableCompression:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func newServer(c config) (*server, error) {
	if c.portalToken == c.gatewayToken || c.portalToken == c.webappToken || c.gatewayToken == c.webappToken {
		return nil, errors.New("the three tokens must be different")
	}
	files, err := loadFiles()
	if err != nil {
		return nil, err
	}
	index := func(endpoints []endpoint) map[string]map[string]endpoint {
		out := map[string]map[string]endpoint{}
		for _, e := range endpoints {
			if out[e.path] == nil {
				out[e.path] = map[string]endpoint{}
			}
			out[e.path][e.method] = e
		}
		return out
	}
	documents := map[string]*document{}
	for _, e := range portalEndpoints {
		if e.answer == answersCRL || e.answer == answersPEM {
			documents[e.path] = &document{turn: make(chan struct{}, 1)}
		}
	}
	return &server{config: c, files: files, documents: documents, portal: index(portalEndpoints), gateway: index(gatewayEndpoints),
		portalClient: newClient(32), gatewayClient: newClient(64)}, nil
}

func sameToken(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", noContent)
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")

	// answers only that this program runs
	if r.URL.Path == "/healthz" {
		_, _ = io.WriteString(w, "ok")
		return
	}

	// one header with both, so that a certificate is never read from one that the reverse proxy passed on from a client
	headers := r.Header.Values(proxyHeader)
	if len(headers) == 0 && r.Method == http.MethodGet && r.URL.Path == crlPath && r.URL.RawPath == "" {
		// the CRL is public and signed, so caddy-http, which passes it on over plain HTTP, needs no token
		s.pass(w, r, s.portal[crlPath][http.MethodGet], s.portalClient, "")
		return
	}
	if len(headers) != 1 {
		s.refuse(w, r, refusal{status: 401, code: "PROXY_AUTH_INVALID", message: "This request didn't come through the reverse proxy."})
		return
	}
	token, certificate, _ := strings.Cut(strings.TrimSpace(headers[0]), " ")
	isPortal, isGateway := sameToken(token, s.portalToken), sameToken(token, s.gatewayToken)

	switch {
	case isPortal:
		s.serve(w, r, s.portal, s.portalClient, certificate)
	case isGateway:
		s.serve(w, r, s.gateway, s.gatewayClient, certificate)
	default:
		s.refuse(w, r, refusal{status: 401, code: "PROXY_AUTH_INVALID", message: "This request didn't come through the reverse proxy."})
	}
}

func (s *server) serve(w http.ResponseWriter, r *http.Request, endpoints map[string]map[string]endpoint, client *http.Client,
	certificate string) {
	// compared as it was sent: a path that could be read in more than one way matches nothing
	path := r.URL.Path
	if r.URL.RawPath != "" {
		path = ""
	}
	methods, found := endpoints[path]
	if !found {
		if client == s.portalClient && s.files.serve(w, r, path) {
			return
		}
		s.refuse(w, r, refusal{status: 404, code: "NOT_FOUND", message: "There is nothing here."})
		return
	}
	e, found := methods[r.Method]
	if !found {
		s.refuse(w, r, refusal{status: 405, code: "METHOD_NOT_ALLOWED", message: "This method can't be used here."})
		return
	}
	s.pass(w, r, e, client, certificate)
}

// --- the gateway ---

// Letters and digits only, in lower case: programs behind the gateway may read "Remote_User" or "Remote.User" as Remote-User.
func plainName(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return -1
	}, name)
}

// The gateway asks about a request with that request's own headers. It has already removed what only it may tell a service,
// and chosen the service by the hostname. If an error in the gateway ever lets something through, it's noticed here.
func checkForwarded(r *http.Request) *refusal {
	for name := range r.Header {
		plain := plainName(name)
		reserved := plain == plainName(proxyHeader) && name != http.CanonicalHeaderKey(proxyHeader)
		for _, identity := range identityHeaders {
			reserved = reserved || plain == plainName(identity)
		}
		if reserved {
			return &refusal{status: http.StatusBadRequest, code: "INVALID_REQUEST", message: "The request has a header that only the reverse proxy may set."}
		}
	}
	hosts, asked := r.Header.Values("X-Forwarded-Host"), r.URL.Query()["hostname"]
	if len(hosts) != 1 || len(asked) != 1 || asked[0] == "" || hostnameOf(hosts[0]) != asked[0] {
		return &refusal{status: http.StatusMisdirectedRequest, code: "INVALID_REQUEST", message: "The request is for another hostname."}
	}
	return nil
}

func hostnameOf(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// --- the request ---

func (s *server) pass(w http.ResponseWriter, r *http.Request, e endpoint, client *http.Client, certificate string) {
	refuse := func(reason refusal) {
		if e.otherwise != "" {
			slog.Warn("Request refused", "path", r.URL.Path, "reason", reason.message, "client", clientOf(r))
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Location", e.otherwise)
			w.WriteHeader(http.StatusSeeOther)
			return
		}
		s.refuse(w, r, reason)
	}
	// Whoever signs in opens these addresses in the browser, and would see the JSON of an error
	isPage := e.answer == answersRedirect && strings.Contains(r.Header.Get("Accept"), "text/html")
	fail := func(reason refusal) {
		if isPage {
			e.otherwise = "/access?sign-in=failed"
		}
		refuse(reason)
	}

	// browsers say so when another website is behind the request
	if site := r.Header.Get("Sec-Fetch-Site"); r.Method != http.MethodGet && site != "" && site != "same-origin" && site != "none" {
		refuse(refusal{status: 403, code: "CROSS_SITE_REQUEST", message: "Requests from other websites are refused."})
		return
	}

	query, reason := readQuery(r, e.query)
	if reason != nil {
		refuse(*reason)
		return
	}
	if e.answer == answersAuthorization {
		if reason := checkForwarded(r); reason != nil {
			refuse(*reason)
			return
		}
	}
	body, reason := readBody(w, r, e.body)
	if reason != nil {
		refuse(*reason)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	target := s.webappURL + e.path
	if query != "" {
		target += "?" + query
	}
	var content io.Reader
	if body != nil {
		content = bytes.NewReader(body)
	}
	out, err := http.NewRequestWithContext(ctx, e.method, target, content)
	if err != nil {
		slog.Error("Unable to make a request", "path", e.path, "error", err.Error())
		refuse(unavailable)
		return
	}
	out.Header.Set("User-Agent", "tinypki-dmz")
	out.Header.Set("Accept", "application/json")
	if e.answer == answersAuthorization && strings.Contains(r.Header.Get("Accept"), "text/html") {
		out.Header.Set("Accept", "text/html")
	}
	if body != nil {
		out.Header.Set("Content-Type", "application/json")
	}
	if address := clientOf(r); address != "" {
		out.Header.Set("X-Forwarded-For", address)
	}

	credentials := s.webappToken
	if e.certificate {
		der, err := checkCertificate(certificate)
		if err != nil {
			refuse(refusal{status: 401, code: "CLIENT_CERT_INVALID", message: err.Error()})
			return
		}
		if der != "" {
			credentials += " " + der
		}
	}
	out.Header.Set(proxyHeader, credentials)

	if e.session {
		// a cookie that can't be one of ours counts as none
		if cookies := r.CookiesNamed(sessionCookie); len(cookies) == 1 {
			if value, err := checkSession(cookies[0].Value); err == nil {
				out.Header.Set("Cookie", sessionCookie+"="+value)
			}
		}
	}

	var res *http.Response
	if d := s.documents[e.path]; d != nil {
		res, err = d.get(client, out)
	} else {
		res, err = client.Do(out)
	}
	if err != nil {
		slog.Error("The webapp doesn't answer", "path", e.path, "error", err.Error())
		fail(unavailable)
		return
	}
	defer res.Body.Close()

	if isPage && res.StatusCode >= 400 {
		fail(refusal{message: fmt.Sprintf("The webapp answered with the status %d.", res.StatusCode)})
		return
	}

	if err := s.answer(w, e, res); err != nil {
		slog.Error("Unexpected answer of the webapp", "path", e.path, "status", res.StatusCode, "error", err.Error())
		for _, name := range []string{"Set-Cookie", "Location", "Content-Type", "Cache-Control", "Retry-After", "X-Time-Generated"} {
			w.Header().Del(name)
		}
		fail(unavailable)
	}
}

func clientOf(r *http.Request) string {
	if values := r.Header.Values("X-Forwarded-For"); len(values) > 0 {
		return clientAddress(values[len(values)-1])
	}
	return ""
}

func incorrect(place, name, message string) *refusal {
	return &refusal{status: http.StatusUnprocessableEntity, code: "INVALID_REQUEST", message: fmt.Sprintf("%s %q: %s", place, name, message)}
}

// Only the parameters that the endpoint has. Identity providers add others, which nobody needs.
func readQuery(r *http.Request, fields []field) (string, *refusal) {
	if len(fields) == 0 {
		return "", nil
	}
	if len(r.URL.RawQuery) > maxQuery {
		return "", incorrect("parameter", "", "The address is too long.")
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", incorrect("parameter", "", "The address can't be read.")
	}
	out := url.Values{}
	for _, f := range fields {
		given := values[f.name]
		if len(given) > 1 {
			return "", incorrect("parameter", f.name, "It can be given only once.")
		}
		if len(given) == 0 {
			if f.required {
				return "", incorrect("parameter", f.name, "It is required.")
			}
			continue
		}
		value, err := f.check(given[0])
		if err != nil {
			return "", incorrect("parameter", f.name, err.Error())
		}
		out.Set(f.name, value)
	}
	return out.Encode(), nil
}

func readBody(w http.ResponseWriter, r *http.Request, fields []field) ([]byte, *refusal) {
	if len(fields) == 0 {
		return nil, nil
	}
	// other websites can't send this type without asking first
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		return nil, &refusal{status: http.StatusUnsupportedMediaType, code: "INVALID_REQUEST", message: "The request must be application/json."}
	}
	content, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		return nil, &refusal{status: http.StatusRequestEntityTooLarge, code: "INVALID_REQUEST", message: "The request is too large."}
	}
	var given map[string]json.RawMessage
	if json.Unmarshal(content, &given) != nil || given == nil {
		return nil, &refusal{status: http.StatusUnprocessableEntity, code: "INVALID_REQUEST", message: "The request isn't a JSON object."}
	}
	out := map[string]string{}
	for _, f := range fields {
		raw, exists := given[f.name]
		if !exists || string(raw) == "null" {
			if f.required {
				return nil, incorrect("field", f.name, "It is required.")
			}
			continue
		}
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return nil, incorrect("field", f.name, "It must be a string.")
		}
		value, err := f.check(text)
		if err != nil && f.refusal != nil {
			reason := *f.refusal
			if reason.message == "" {
				reason.message = err.Error()
			}
			return nil, &reason
		}
		if err != nil {
			return nil, incorrect("field", f.name, err.Error())
		}
		out[f.name] = value
	}
	content, _ = json.Marshal(out)
	return content, nil
}

// --- the answer ---

var (
	unavailable = refusal{status: http.StatusBadGateway, code: "UNAVAILABLE", message: "TinyPKI doesn't answer at the moment. Try again later."}

	seconds   = regexp.MustCompile(`\A[0-9]{1,6}\z`)
	timestamp = regexp.MustCompile(`\A[0-9T:.+Z-]{1,40}\z`)
)

// What a service is told about whoever uses it.
var identityHeaders = []string{"Remote-User", "Remote-Name", "Remote-Email", "Remote-Groups"}

func (s *server) answer(w http.ResponseWriter, e endpoint, res *http.Response) error {
	h := w.Header()

	if value := res.Header.Get("Retry-After"); seconds.MatchString(value) {
		h.Set("Retry-After", value)
	}
	h.Set("Cache-Control", "no-store")

	if e.session {
		if err := setSession(h, res); err != nil {
			return err
		}
	}

	if res.StatusCode >= 400 {
		if e.answer == answersAuthorization && isType(res, "text/html") {
			h.Set("Content-Security-Policy", refusalCSP)
			return copyChecked(w, res, "text/html; charset=utf-8", nil)
		}
		return copyChecked(w, res, "application/json", json.Valid)
	}

	expected := http.StatusOK
	switch e.answer {
	case answersNothing:
		expected = http.StatusNoContent
	case answersRedirect:
		expected = http.StatusSeeOther
	}
	if res.StatusCode != expected {
		return errors.New("unexpected status")
	}

	switch e.answer {
	case answersNothing:
		w.WriteHeader(expected)
		return nil
	case answersRedirect:
		location := res.Header.Get("Location")
		if err := checkLocation(location, s.adminURL); err != nil {
			return fmt.Errorf("Location: %w", err)
		}
		h.Set("Location", location)
		w.WriteHeader(expected)
		return nil
	case answersAuthorization:
		for _, name := range identityHeaders {
			if value := res.Header.Get(name); value != "" {
				if len(value) > 8<<10 || strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
					return fmt.Errorf("%s: incorrect value", name)
				}
				h.Set(name, value)
			}
		}
		w.WriteHeader(expected)
		return nil
	case answersCRL, answersPEM:
		if value := res.Header.Get("X-Time-Generated"); timestamp.MatchString(value) {
			h.Set("X-Time-Generated", value)
		}
		h.Del("Cache-Control")
		h.Set("Content-Type", map[answer]string{answersCRL: "application/pkix-crl", answersPEM: "application/x-pem-file"}[e.answer])
		h.Set("Content-Length", fmt.Sprint(res.ContentLength))
		w.WriteHeader(expected)
		// complete already, see document
		_, _ = io.Copy(w, res.Body)
		return nil
	}
	return copyChecked(w, res, "application/json", json.Valid)
}

func isType(res *http.Response, expected string) bool {
	kind, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	return err == nil && kind == expected
}

func copyChecked(w http.ResponseWriter, res *http.Response, contentType string, valid func([]byte) bool) error {
	if kind, _, _ := mime.ParseMediaType(contentType); !isType(res, kind) {
		return errors.New("unexpected type")
	}
	content, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return err
	}
	if len(content) > maxAnswer || (valid != nil && !valid(content)) {
		return errors.New("unexpected content")
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(res.StatusCode)
	_, _ = w.Write(content)
	return nil
}

// The only cookie there is, always with the same attributes.
func setSession(h http.Header, res *http.Response) error {
	for _, line := range res.Header.Values("Set-Cookie") {
		cookie, err := http.ParseSetCookie(line)
		if err != nil || cookie.Name != sessionCookie {
			return errors.New("unexpected cookie")
		}
		value, age := "", 0
		if cookie.MaxAge > 0 {
			if value, err = checkSession(cookie.Value); err != nil {
				return errors.New("unexpected cookie")
			}
			age = cookie.MaxAge
		}
		h.Add("Set-Cookie", fmt.Sprintf("%s=%s; HttpOnly; Max-Age=%d; Path=/; SameSite=lax; Secure", sessionCookie, value, age))
	}
	return nil
}

// In the format of the webapp's own errors, which the portal shows.
func (s *server) refuse(w http.ResponseWriter, r *http.Request, reason refusal) {
	slog.Warn("Request refused", "method", r.Method, "path", truncate(r.URL.Path), "status", reason.status,
		"reason", truncate(reason.message), "client", clientOf(r))
	var content any = map[string]any{"error": map[string]string{"code": reason.code, "message": reason.message}}
	if reason.detail {
		content = map[string]string{"detail": reason.message}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(reason.status)
	_ = json.NewEncoder(w).Encode(content)
}

func truncate(value string) string {
	if len(value) > 200 {
		return value[:200] + "..."
	}
	return value
}
