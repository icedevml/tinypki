package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// `dmz acme` is another service, in the intranet: it stands between the panel's reverse proxy and Step CA, and lets nothing
// but ACME (RFC 8555) through. It has no tokens, and doesn't serve the portal.
//
//	server -> caddy-admin -> acme -> Step CA
//
// As for the webapp, requests are made anew of what was checked. The signature in an ACME request is over two of its fields and
// not over the JSON around them, so that can be written again too. Whether a signature is right is up to Step CA.

const (
	maxACMERequest = 256 << 10
	jose           = "application/jose+json"
	problem        = "application/problem+json"
	pemChain       = "application/pem-certificate-chain"
)

var (
	// The resources of Step CA's ACME server (acme/api/handler.go there), after the provisioner's name
	acmeRead  = regexp.MustCompile(`\A(directory|new-nonce)\z`)
	acmeWrite = regexp.MustCompile(`\A(new-account|new-order|revoke-cert|key-change` +
		`|(account|order|authz|certificate)/[A-Za-z0-9_-]{1,128}` +
		`|account/[A-Za-z0-9_-]{1,128}/orders|order/[A-Za-z0-9_-]{1,128}/finalize` +
		`|challenge/[A-Za-z0-9_-]{1,128}/[A-Za-z0-9_-]{1,128})\z`)

	checkHost  = pattern(`[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?`, 260)
	checkNonce = pattern(`[A-Za-z0-9_-]+`, 256)
)

type acmeServer struct {
	stepCA string
	client *http.Client
}

func newACMEServer(stepCA, rootFile string) *acmeServer {
	client := newClient(32)
	client.Transport.(*http.Transport).DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		// read for each connection: the webapp writes the file after this program has started, and again when it changes
		content, err := os.ReadFile(rootFile)
		if err != nil {
			return nil, err
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(content) {
			return nil, errors.New("Step CA's root certificate can't be read")
		}
		dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{RootCAs: roots}}
		return dialer.DialContext(ctx, network, address)
	}
	return &acmeServer{stepCA: stepCA, client: client}
}

// The path to ask Step CA for, or "" if it isn't a part of ACME. Step CA decodes the provisioner's name once more than others,
// so it can't have a "%" that would mean something else there.
func acmePath(address *url.URL) (path string, reads bool) {
	if strings.Contains(strings.ToLower(address.EscapedPath()), "%2f") {
		return "", false
	}
	rest, found := strings.CutPrefix(address.Path, "/acme/")
	provisioner, resource, _ := strings.Cut(rest, "/")
	if !found || provisioner == "." || provisioner == ".." || strings.ContainsAny(provisioner, `%\`) {
		return "", false
	}
	if _, err := checkName(provisioner); err != nil {
		return "", false
	}
	reads = acmeRead.MatchString(resource)
	if !reads && !acmeWrite.MatchString(resource) {
		return "", false
	}
	return address.Path, reads
}

// A JWS in the only form that RFC 8555 allows (6.2): one signature, and no unprotected header.
func readJWS(w http.ResponseWriter, r *http.Request) ([]byte, *refusal) {
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != jose {
		return nil, &refusal{status: http.StatusUnsupportedMediaType, message: "The request must be " + jose + "."}
	}
	content, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxACMERequest))
	if err != nil {
		return nil, &refusal{status: http.StatusRequestEntityTooLarge, message: "The request is too large."}
	}
	malformed := func(message string) *refusal { return &refusal{status: http.StatusBadRequest, message: message} }

	var given map[string]json.RawMessage
	if json.Unmarshal(content, &given) != nil || given == nil {
		return nil, malformed("The request isn't a JSON object.")
	}
	if len(given) != 3 {
		return nil, malformed("The request must consist of protected, payload and signature.")
	}
	out := map[string]string{}
	for _, name := range []string{"protected", "payload", "signature"} {
		var text *string
		if json.Unmarshal(given[name], &text) != nil || text == nil {
			return nil, malformed(name + " must be a string.")
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(*text)
		// decoding skips line breaks
		if err != nil || strings.ContainsAny(*text, "\r\n") {
			return nil, malformed(name + " isn't encoded with base64url.")
		}
		// the payload is empty when something is only read
		if len(decoded) == 0 && name != "payload" {
			return nil, malformed(name + " is empty.")
		}
		if name == "protected" {
			var header map[string]json.RawMessage
			if json.Unmarshal(decoded, &header) != nil || header == nil {
				return nil, malformed("The protected header isn't a JSON object.")
			}
		}
		out[name] = *text
	}
	content, _ = json.Marshal(out)
	return content, nil
}

func (s *acmeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if r.URL.Path == "/healthz" {
		_, _ = io.WriteString(w, "ok")
		return
	}

	path, reads := acmePath(r.URL)
	if path == "" {
		s.refuse(w, r, refusal{status: http.StatusNotFound, message: "There is nothing here."})
		return
	}
	if isRead := r.Method == http.MethodGet || r.Method == http.MethodHead; isRead != reads || !isRead && r.Method != http.MethodPost {
		s.refuse(w, r, refusal{status: http.StatusMethodNotAllowed, message: "This method can't be used here."})
		return
	}
	// Step CA builds the addresses it gives to clients from it, and compares them with the signed ones
	host, err := checkHost(r.Host)
	if err != nil {
		s.refuse(w, r, refusal{status: http.StatusBadRequest, message: "Incorrect hostname."})
		return
	}
	var body io.Reader
	if !reads {
		content, reason := readJWS(w, r)
		if reason != nil {
			s.refuse(w, r, *reason)
			return
		}
		body = bytes.NewReader(content)
	}

	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	out, err := http.NewRequestWithContext(ctx, r.Method, s.stepCA+(&url.URL{Path: path}).EscapedPath(), body)
	if err != nil {
		slog.Error("Unable to make a request", "path", truncate(path), "error", err.Error())
		s.refuse(w, r, noStepCA)
		return
	}
	out.Host = host
	out.Header.Set("User-Agent", "tinypki-acme")
	if body != nil {
		out.Header.Set("Content-Type", jose)
	}
	if address := clientOf(r); address != "" {
		out.Header.Set("X-Forwarded-For", address)
	}

	res, err := s.client.Do(out)
	if err != nil {
		slog.Error("Step CA doesn't answer", "path", truncate(path), "error", err.Error())
		s.refuse(w, r, noStepCA)
		return
	}
	defer res.Body.Close()

	if err := answerACME(w, r, res, host); err != nil {
		slog.Error("Unexpected answer of Step CA", "path", truncate(path), "status", res.StatusCode, "error", err.Error())
		for _, name := range []string{"Replay-Nonce", "Location", "Link", "Retry-After"} {
			w.Header().Del(name)
		}
		s.refuse(w, r, noStepCA)
	}
}

func answerACME(w http.ResponseWriter, r *http.Request, res *http.Response, host string) error {
	if res.StatusCode < 200 || res.StatusCode >= 300 && res.StatusCode < 400 {
		return errors.New("unexpected status")
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")

	if value := res.Header.Get("Replay-Nonce"); value != "" {
		if _, err := checkNonce(value); err != nil {
			return errors.New("unexpected nonce")
		}
		h.Set("Replay-Nonce", value)
	}
	if value := res.Header.Get("Retry-After"); seconds.MatchString(value) {
		h.Set("Retry-After", value)
	}
	// only to other parts of this ACME server
	own := "https://" + host + "/acme/"
	if value := res.Header.Get("Location"); value != "" {
		if !strings.HasPrefix(value, own) {
			return errors.New("unexpected Location")
		}
		h.Set("Location", value)
	}
	for _, value := range res.Header.Values("Link") {
		if !strings.HasPrefix(value, "<"+own) {
			return errors.New("unexpected Link")
		}
		h.Add("Link", value)
	}

	if r.Method == http.MethodHead || res.StatusCode == http.StatusNoContent {
		w.WriteHeader(res.StatusCode)
		return nil
	}
	for kind, valid := range map[string]func([]byte) bool{"application/json": json.Valid, problem: json.Valid, pemChain: onlyCertificates} {
		if isType(res, kind) {
			return copyChecked(w, res, kind, valid)
		}
	}
	// some of its answers have no content, e.g. after revoking
	if content, err := io.ReadAll(io.LimitReader(res.Body, 1)); err != nil || len(content) > 0 {
		return errors.New("unexpected type")
	}
	w.WriteHeader(res.StatusCode)
	return nil
}

func onlyCertificates(content []byte) bool {
	found := false
	for len(bytes.TrimSpace(content)) > 0 {
		var block *pem.Block
		if block, content = pem.Decode(content); block == nil || block.Type != "CERTIFICATE" {
			return false
		}
		found = true
	}
	return found
}

var noStepCA = refusal{status: http.StatusBadGateway, message: "Step CA doesn't answer at the moment. Try again later."}

// In the format of ACME's errors (RFC 8555, 6.7), which clients show.
func (s *acmeServer) refuse(w http.ResponseWriter, r *http.Request, reason refusal) {
	slog.Warn("Request refused", "method", r.Method, "path", truncate(r.URL.Path), "status", reason.status,
		"reason", reason.message, "client", clientOf(r))
	kind := "malformed"
	if reason.status >= 500 {
		kind = "serverInternal"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", problem)
	w.WriteHeader(reason.status)
	_, _ = fmt.Fprintf(w, `{"type":"urn:ietf:params:acme:error:%s","detail":%q,"status":%d}`+"\n", kind, reason.message, reason.status)
}
