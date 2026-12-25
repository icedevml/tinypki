package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const acmeHost = "admin.example.lan:14443"

var (
	b64  = base64.RawURLEncoding.EncodeToString
	aJWS = `{"protected":"` + b64([]byte(`{"alg":"ES256"}`)) + `","payload":"","signature":"` + b64([]byte("signature")) + `"}`
)

// The program in front of a Step CA that answers with `reply`.
func setUpACME(t *testing.T, reply http.HandlerFunc) (http.Handler, *[]received) {
	t.Helper()
	got := &[]received{}
	ca := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		*got = append(*got, received{r, string(body)})
		reply(w, r)
	}))
	t.Cleanup(ca.Close)
	root := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	return newACMEServer(ca.URL, root), got
}

func sendACME(h http.Handler, method, target, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://acme:8080/", strings.NewReader(body))
	r.URL, _ = url.ParseRequestURI(target)
	r.Host = acmeHost
	if body != "" {
		r.Header.Set("Content-Type", jose)
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestOnlyACMEReachesStepCA(t *testing.T) {
	h, got := setUpACME(t, jsonReply(200, `{}`))
	for _, target := range []string{"/", "/acme", "/acme/", "/acme/servers", "/acme/servers/", "/health", "/admin/provisioners", "/1.0/sign",
		"/2.0/acme/servers/directory", "/acme/../admin/provisioners", "/acme/%2e%2e/directory", "/acme/%2E/directory",
		"/acme/%252e%252e/directory", "/acme/a%2Fb/directory", "/acme/a%2fb/directory", "/acme/servers%2Fdirectory", "/acme/a%5Cb/directory",
		"/acme/a%00b/directory", "/acme/a%0Ab/directory", "/acme/servers/directory/", "/acme/servers//directory", "/acme/servers/order/",
		"/acme/servers/order/../../../admin/provisioners", "/acme/servers/order/a%2F..", "/acme/servers/order/a/other", "/acme/servers/new-authz",
		"/acme/servers/challenge/a", "/acme//directory"} {
		for _, method := range []string{"GET", "POST"} {
			if w := sendACME(h, method, target, aJWS); w.Code != 404 {
				t.Errorf("%s %s: %d", method, target, w.Code)
			}
		}
	}
	for _, c := range [][2]string{{"POST", "directory"}, {"POST", "new-nonce"}, {"GET", "new-order"}, {"HEAD", "order/a"}, {"DELETE", "directory"},
		{"PUT", "new-order"}} {
		if w := sendACME(h, c[0], "/acme/servers/"+c[1], aJWS); w.Code != 405 {
			t.Errorf("%s: %d", c, w.Code)
		}
	}
	if len(*got) != 0 {
		t.Fatalf("Step CA got %d requests", len(*got))
	}

	for _, target := range []string{"new-account", "new-order", "revoke-cert", "key-change", "account/a_-1", "account/a/orders", "order/a",
		"order/a/finalize", "authz/a", "certificate/a", "challenge/a/b"} {
		if w := sendACME(h, "POST", "/acme/servers/"+target, aJWS); w.Code != 200 {
			t.Errorf("%s: %d %s", target, w.Code, w.Body)
		}
	}
	for _, target := range []string{"/acme/my%20servers/directory", "/acme/a%2Cb/directory", "/acme/%C5%BC/new-nonce"} {
		w := sendACME(h, "GET", target, "")
		expected, _ := url.PathUnescape(target)
		if last := (*got)[len(*got)-1]; w.Code != 200 || last.URL.Path != expected {
			t.Errorf("%s: %d, %s", target, w.Code, last.URL.Path)
		}
	}
}

func TestACMERequestsAreMadeAnew(t *testing.T) {
	h, got := setUpACME(t, jsonReply(200, `{}`))
	body := strings.Replace(aJWS, `{"protected"`, "{\n \"protected\"", 1)
	sendACME(h, "POST", "/acme/servers/new-order?x=y", body, "X-TinyPKI-Proxy", "token", "Cookie", "a=b", "Authorization", "x",
		"X-Forwarded-For", "192.0.2.9, 192.0.2.1", "Content-Type", jose+"; charset=utf-8")
	r := (*got)[0]
	var sent, received map[string]string
	_ = json.Unmarshal([]byte(aJWS), &sent)
	if json.Unmarshal([]byte(r.body), &received) != nil || len(received) != 3 || received["protected"] != sent["protected"] ||
		received["signature"] != sent["signature"] || received["payload"] != "" || strings.Contains(r.body, "\n") {
		t.Errorf("body: %s", r.body)
	}
	if r.Host != acmeHost || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != jose || r.Header.Get("X-Forwarded-For") != "192.0.2.1" {
		t.Errorf("%s %s %v", r.Host, r.URL, r.Header)
	}
	for _, name := range []string{"X-TinyPKI-Proxy", "Cookie", "Authorization"} {
		if r.Header.Get(name) != "" {
			t.Errorf("%s was passed on", name)
		}
	}
}

func TestIncorrectACMERequests(t *testing.T) {
	h, got := setUpACME(t, jsonReply(200, `{}`))
	with := func(old, new string) string { return strings.Replace(aJWS, old, new, 1) }
	for _, body := range []string{"x", "[]", "null", "{}", with(`"payload":"",`, ""), with(`"payload":""`, `"payload":null`),
		with(`"payload":""`, `"payload":{}`), with(`"payload":""`, `"payload":"a+b="`), with(`"payload":""`, `"payload":"YW\nJj"`),
		with(`"payload":""`, `"payload":"","header":{}`), with(`"payload"`, `"signatures"`), with(b64([]byte("signature")), ""),
		with(b64([]byte(`{"alg":"ES256"}`)), b64([]byte(`[]`)))} {
		if w := sendACME(h, "POST", "/acme/servers/new-order", body); w.Code != 400 || !json.Valid(w.Body.Bytes()) ||
			w.Header().Get("Content-Type") != problem {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	if w := sendACME(h, "POST", "/acme/servers/new-order", aJWS, "Content-Type", "application/json"); w.Code != 415 {
		t.Errorf("type: %d", w.Code)
	}
	if w := sendACME(h, "POST", "/acme/servers/new-order", strings.Repeat(" ", maxACMERequest)+aJWS); w.Code != 413 {
		t.Errorf("size: %d", w.Code)
	}
	if len(*got) != 0 {
		t.Errorf("Step CA got %d requests", len(*got))
	}
}

func TestACMEAnswersAreChecked(t *testing.T) {
	own := "https://" + acmeHost + "/acme/servers/"
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}))
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}))
	for name, c := range map[string]struct {
		status, expected int
		body             string
		headers          []string
	}{
		"order": {201, 201, `{}`, []string{"Content-Type", "application/json", "Location", own + "order/a", "Link", "<" + own + `directory>;rel="index"`,
			"Replay-Nonce", "abc", "Retry-After", "5"}},
		"error":          {400, 400, `{}`, []string{"Content-Type", problem, "Replay-Nonce", "abc"}},
		"certificate":    {200, 200, chain + chain, []string{"Content-Type", pemChain + "; charset=utf-8"}},
		"nothing":        {200, 200, "", nil},
		"a key":          {200, 502, chain + key, []string{"Content-Type", pemChain}},
		"other type":     {200, 502, "<html>", []string{"Content-Type", "text/html"}},
		"incorrect JSON": {200, 502, `{`, []string{"Content-Type", "application/json"}},
		"redirect":       {302, 502, "", []string{"Location", own}},
		"other Location": {200, 502, `{}`, []string{"Content-Type", "application/json", "Location", "https://evil.example/"}},
		"other Link":     {200, 502, `{}`, []string{"Content-Type", "application/json", "Link", `<https://evil.example/>;rel="up"`}},
		"other nonce":    {200, 502, `{}`, []string{"Content-Type", "application/json", "Replay-Nonce", "a b"}},
	} {
		h, _ := setUpACME(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header()["Content-Type"] = nil
			w.Header().Set("X-Internal", "x")
			for i := 0; i < len(c.headers); i += 2 {
				w.Header().Set(c.headers[i], c.headers[i+1])
			}
			w.WriteHeader(c.status)
			_, _ = io.WriteString(w, c.body)
		})
		w := sendACME(h, "POST", "/acme/servers/order/a", aJWS)
		if w.Code != c.expected || w.Header().Get("X-Internal") != "" {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
		for i := 0; i < len(c.headers); i += 2 {
			value := w.Header().Get(c.headers[i])
			if c.expected == 502 && c.headers[i] != "Content-Type" && value != "" {
				t.Errorf("%s: %s is still there", name, c.headers[i])
			}
			if c.expected != 502 && value != strings.TrimSuffix(c.headers[i+1], "; charset=utf-8") {
				t.Errorf("%s: %s: %q", name, c.headers[i], value)
			}
		}
	}
}

func TestStepCAIsVerified(t *testing.T) {
	_, got := setUpACME(t, jsonReply(200, `{}`))
	other := httptest.NewTLSServer(jsonReply(200, `{}`))
	defer other.Close()
	missing := newACMEServer(other.URL, filepath.Join(t.TempDir(), "missing.pem"))
	if w := sendACME(missing, "GET", "/acme/servers/directory", ""); w.Code != 502 || len(*got) != 0 {
		t.Errorf("without a root: %d", w.Code)
	}
	wrong := filepath.Join(t.TempDir(), "root.pem")
	_ = os.WriteFile(wrong, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate(t)}), 0o644)
	if w := sendACME(newACMEServer(other.URL, wrong), "GET", "/acme/servers/directory", ""); w.Code != 502 {
		t.Errorf("another root: %d", w.Code)
	}
}
