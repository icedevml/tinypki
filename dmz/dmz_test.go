package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	webappToken  = "webapp-token-0123456789"
	portalToken  = "portal-token-0123456789"
	gatewayToken = "gateway-token-0123456789"
	adminURL     = "https://admin.example.lan:8443"
)

var session = strings.Repeat("s", 43)

type received struct {
	*http.Request
	body string
}

// The program in front of a webapp that answers with `reply`; what the webapp gets is in the returned slice.
func setUp(t *testing.T, reply http.HandlerFunc) (http.Handler, *[]received) {
	t.Helper()
	got := &[]received{}
	webapp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		*got = append(*got, received{r, string(body)})
		reply(w, r)
	}))
	t.Cleanup(webapp.Close)
	s, err := newServer(config{webappURL: webapp.URL, adminURL: adminURL, webappToken: webappToken, portalToken: portalToken,
		gatewayToken: gatewayToken})
	if err != nil {
		t.Fatal(err)
	}
	return s, got
}

func jsonReply(status int, content string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, content)
	}
}

func send(h http.Handler, method, target, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://dmz:8080/", strings.NewReader(body))
	r.URL, _ = url.ParseRequestURI(target)
	r.Header.Set(proxyHeader, portalToken)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(headers); i += 2 {
		if headers[i+1] == "" {
			r.Header.Del(headers[i])
		} else {
			r.Header.Set(headers[i], headers[i+1])
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func certificate(t *testing.T) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Żaneta"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func csr(t *testing.T, key crypto.Signer, algorithm x509.SignatureAlgorithm) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "a"},
		EmailAddresses: []string{"a@example.com"}, SignatureAlgorithm: algorithm}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestOnlyReverseProxies(t *testing.T) {
	h, got := setUp(t, jsonReply(200, "{}"))
	for _, token := range []string{"", "wrong", webappToken, " ", "Portal-token-0123456789"} {
		for _, path := range []string{"/", "/public/healthz", "/api/me", "/internal/gateway/authorize?hostname=a.test"} {
			if w := send(h, "GET", path, "", proxyHeader, token); w.Code != 401 {
				t.Errorf("token %q, %s: %d", token, path, w.Code)
			}
		}
	}
	r := httptest.NewRequest("GET", "/public/healthz", nil)
	r.Header[http.CanonicalHeaderKey(proxyHeader)] = []string{portalToken, portalToken}
	w := httptest.NewRecorder()
	if h.ServeHTTP(w, r); w.Code != 401 {
		t.Errorf("two headers: %d", w.Code)
	}
	// each token has its own part
	if w := send(h, "GET", "/internal/gateway/authorize?hostname=a.test", ""); w.Code != 404 {
		t.Errorf("the portal asks about services: %d", w.Code)
	}
	for _, path := range []string{"/", "/public/healthz", "/api/me", "/public/api/redeem/providers"} {
		if w := send(h, "GET", path, "", proxyHeader, gatewayToken); w.Code != 404 {
			t.Errorf("the gateway uses the portal's %s: %d", path, w.Code)
		}
	}
	if len(*got) != 0 {
		t.Errorf("%d requests reached the webapp", len(*got))
	}
	if w := send(h, "GET", "/healthz", "", proxyHeader, ""); w.Code != 200 {
		t.Errorf("health check: %d", w.Code)
	}
}

func TestCRLWithoutToken(t *testing.T) {
	h, got := setUp(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write([]byte("0"))
	})
	for _, request := range [][2]string{{"POST", crlPath}, {"HEAD", crlPath}, {"GET", crlPath + "/"}, {"GET", "/public/api/%63rl"},
		{"GET", "/public/api/roots.pem"}, {"GET", "/access"}} {
		if w := send(h, request[0], request[1], "", proxyHeader, ""); w.Code != 401 {
			t.Errorf("%v: %d", request, w.Code)
		}
	}
	if w := send(h, "GET", crlPath, "", proxyHeader, "wrong"); w.Code != 401 {
		t.Errorf("wrong token: %d", w.Code)
	}
	if len(*got) != 0 {
		t.Errorf("%d requests reached the webapp", len(*got))
	}
	send(h, "GET", crlPath, "", proxyHeader, "")
	if len(*got) != 1 || (*got)[0].Header.Get(proxyHeader) != webappToken {
		t.Errorf("the webapp got %v", *got)
	}
}

func TestNothingElseReachesTheWebapp(t *testing.T) {
	h, got := setUp(t, jsonReply(200, "{}"))
	for _, path := range []string{"/api/admins", "/api/me/", "/api/me/../admins", "/api%2Fme", "/api/m%65%2f", "//api/me", "/openapi.json",
		"/public/docs", "/public/api/", "/public/api/../../api/admins", "/public/api/%2e%2e/admins", "/public/api/crl/", "/public/x",
		"/internal/gateway/authorize", "/acme/x/directory", "/assets/missing.js", "/assets/../index.html", "/vendor/", "/..%2fetc/passwd"} {
		if w := send(h, "GET", path, ""); w.Code != 404 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	for _, c := range [][2]string{{"POST", "/api/me"}, {"PUT", "/public/healthz"}, {"DELETE", "/public/api/redeem/init"},
		{"GET", "/public/api/redeem/init"}, {"CONNECT", "/public/api/crl"}} {
		if w := send(h, c[0], c[1], ""); w.Code != 405 {
			t.Errorf("%v: %d", c, w.Code)
		}
	}
	if w := send(h, "POST", "/", "{}"); w.Code != 404 {
		t.Errorf("POST to a page: %d", w.Code)
	}
	if len(*got) != 0 {
		t.Errorf("%d requests reached the webapp: %v", len(*got), (*got)[0].URL)
	}
}

func TestRequestsAreMadeAnew(t *testing.T) {
	h, got := setUp(t, jsonReply(200, `{"ok": true}`))
	w := send(h, "POST", "/public/api/redeem/init?x=1", `{"redeem_code": "AAAA-BBBB-CCCC-DDDD-EEEE", "extra": {"a": [1]}}`,
		"X-Forwarded-For", "6.6.6.6, 10.1.2.3", "X-Other", "x", "Authorization", "Basic eA==", "Host", "evil",
		"Cookie", "other=1; "+sessionCookie+"="+session, "User-Agent", "curl")
	if w.Code != 200 || w.Body.String() != `{"ok": true}` {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	r := (*got)[0]
	if r.URL.String() != "/public/api/redeem/init" || r.body != `{"redeem_code":"AAAA-BBBB-CCCC-DDDD-EEEE"}` {
		t.Errorf("%s %s", r.URL, r.body)
	}
	want := map[string]string{proxyHeader: webappToken, "X-Forwarded-For": "10.1.2.3", "Cookie": sessionCookie + "=" + session,
		"User-Agent": "tinypki-dmz", "Accept": "application/json", "Content-Type": "application/json"}
	for name, value := range want {
		if r.Header.Get(name) != value {
			t.Errorf("%s: %q", name, r.Header.Get(name))
		}
	}
	if len(r.Header) != len(want)+1 { // Content-Length
		t.Errorf("headers: %v", r.Header)
	}

	// where there is no use for the session or the certificate, they stay here
	send(h, "GET", "/public/api/redeem/providers", "", "Cookie", sessionCookie+"="+session, proxyHeader, portalToken+" "+
		base64.StdEncoding.EncodeToString(certificate(t)))
	if r := (*got)[1]; r.Header.Get("Cookie") != "" || r.Header.Get(proxyHeader) != webappToken {
		t.Errorf("headers: %v", r.Header)
	}
}

func TestIncorrectInput(t *testing.T) {
	h, got := setUp(t, jsonReply(200, "{}"))
	token := "a.b.c.d.e"
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	good := csr(t, key, x509.ECDSAWithSHA384)
	block, _ := pem.Decode([]byte(good))
	block.Bytes[len(block.Bytes)-1] ^= 1
	forged := string(pem.EncodeToMemory(block))
	quote := func(s string) string { return strings.ReplaceAll(s, "\n", `\n`) }

	for _, c := range []struct {
		path, body string
		status     int
	}{
		{"init", ``, 415}, {"init", `[]`, 422}, {"init", `null`, 422}, {"init", `{`, 422}, {"init", `{}`, 422}, {"init", `{} {}`, 422},
		{"init", `{"redeem_code": 1}`, 422}, {"init", `{"redeem_code": null}`, 422}, {"init", `{"redeem_code": ["AAAA-BBBB-CCCC-DDDD-EEEE"]}`, 422},
		{"init", `{"redeem_code": "aaaa-bbbb-cccc-dddd-eeee"}`, 422}, {"init", `{"redeem_code": "AAAA-BBBB-CCCC-DDDD-EEEE\n"}`, 422},
		{"init", `{"Redeem_Code": "AAAA-BBBB-CCCC-DDDD-EEEE"}`, 422},
		{"init", `{"redeem_code": "` + strings.Repeat("A", maxRequestBody) + `"}`, 413},
		{"server-side", `{"token": ""}`, 401}, {"server-side", `{"token": "a.b.c.d"}`, 401}, {"server-side", `{}`, 422},
		{"server-side", `{"token": "a.b.c.d.` + strings.Repeat("e", 5000) + `"}`, 401},
		{"client-side", `{"token": "` + token + `"}`, 422}, {"client-side", `{"token": "` + token + `", "csr": "x"}`, 400},
		{"client-side", `{"token": "` + token + `", "csr": "` + quote(forged) + `"}`, 400},
		{"client-side", `{"token": "` + token + `", "csr": "` + quote(good+good) + `"}`, 400},
		{"client-side", `{"token": "x", "csr": "` + quote(good) + `"}`, 401},
		{"send-code", `{"step": "0f2b6a51c3de9a4"}`, 422}, {"send-code", `{"step": "../../../../admin"}`, 422},
		{"verify-code", `{"step": "0f2b6a51c3de9a47", "code": "12345"}`, 422}, {"verify-code", `{"step": "0f2b6a51c3de9a47", "code": "１２３４５６"}`, 422},
		{"start", `{"blueprint": "a\u0000b"}`, 422}, {"start", `{"blueprint": ""}`, 422},
	} {
		if w := send(h, "POST", "/public/api/redeem/"+c.path, c.body); w.Code != c.status {
			t.Errorf("%s %.80s: %d %s", c.path, c.body, w.Code, w.Body)
		}
	}
	for _, query := range []string{"provider=a&provider=b", "provider=", "provider=%00", "provider=%ff", "provider=%", "choose_account=1", "provider=a;b=c"} {
		if w := send(h, "GET", "/public/api/redeem/sign-in?"+query, ""); w.Code != 422 {
			t.Errorf("sign-in?%s: %d", query, w.Code)
		}
	}
	// browsers that come back from an identity provider see the page
	for _, query := range []string{"state=x", "state=" + session + "&code=%0a", "state=" + session + "&state=" + session,
		"iss=javascript:x", "error=%c5%82", "code=" + strings.Repeat("x", 9000)} {
		if w := send(h, "GET", "/public/api/redeem/callback?"+query, ""); w.Code != 303 || w.Header().Get("Location") != "/access?sign-in=expired" {
			t.Errorf("callback?%s: %d", query, w.Code)
		}
	}
	for _, site := range []string{"cross-site", "same-site", "x"} {
		if w := send(h, "DELETE", "/public/api/redeem/session", "", "Sec-Fetch-Site", site); w.Code != 403 {
			t.Errorf("from %s: %d", site, w.Code)
		}
	}
	if len(*got) != 0 {
		t.Errorf("%d requests reached the webapp: %v %s", len(*got), (*got)[0].URL, (*got)[0].body)
	}
}

func TestCSR(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	for _, value := range []string{csr(t, p384, x509.ECDSAWithSHA384), csr(t, p521, x509.ECDSAWithSHA512), csr(t, rsaKey, x509.SHA256WithRSA),
		csr(t, rsaKey, x509.SHA384WithRSAPSS), csr(t, edKey, x509.PureEd25519)} {
		// headers and text around it go away
		if out, err := checkCSR("some text\n" + strings.ReplaceAll(value, "\n", "\r\n")); err != nil || out != value {
			t.Errorf("%v\n%s", err, out)
		}
	}
	if _, err := checkCSR(strings.Repeat("x", maxCSRSize+1)); err == nil {
		t.Error("too long")
	}
	if _, err := checkCSR(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate(t)}))); err == nil {
		t.Error("a certificate")
	}
}

// The same primes with another public exponent, if they allow it
func withExponent(key *rsa.PrivateKey, e int) *rsa.PrivateKey {
	p, q := key.Primes[0], key.Primes[1]
	one := big.NewInt(1)
	d := new(big.Int).ModInverse(big.NewInt(int64(e)), new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one)))
	if d == nil {
		return nil
	}
	out := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: key.N, E: e}, D: d, Primes: []*big.Int{p, q}}
	out.Precompute()
	return out
}

func TestCostlyCSR(t *testing.T) {
	generate := func(bits int) *rsa.PrivateKey {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	if _, err := checkCSR(csr(t, generate(4096), x509.SHA256WithRSA)); err != nil {
		t.Errorf("4096 bits: %v", err)
	}
	if _, err := checkCSR(csr(t, generate(4104), x509.SHA256WithRSA)); err == nil || !strings.Contains(err.Error(), "bits") {
		t.Errorf("4104 bits: %v", err)
	}
	for _, e := range []int{3, 1<<31 - 1} {
		key := withExponent(generate(2048), e)
		for key == nil {
			key = withExponent(generate(2048), e)
		}
		if _, err := checkCSR(csr(t, key, x509.SHA256WithRSA)); err == nil || !strings.Contains(err.Error(), "exponent") {
			t.Errorf("exponent %d: %v", e, err)
		}
	}
}

func TestCertificate(t *testing.T) {
	h, got := setUp(t, jsonReply(200, "{}"))
	der := certificate(t)
	encoded := base64.StdEncoding.EncodeToString(der)
	nginx := url.PathEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	for _, c := range []struct {
		sent, passedOn string
		status         int
	}{
		{encoded, webappToken + " " + encoded, 200}, {nginx, webappToken + " " + encoded, 200}, {"", webappToken, 200},
		{caddyPlaceholder, webappToken, 200}, {"MIIx", "", 401}, {encoded + " " + encoded, "", 401}, {encoded + "AAAA", "", 401}, {"%zz", "", 401},
	} {
		*got = nil
		w := send(h, "GET", "/api/me", "", proxyHeader, portalToken+" "+c.sent)
		if w.Code != c.status || (c.status == 200 && (*got)[0].Header.Get(proxyHeader) != c.passedOn) || (c.status != 200 && len(*got) > 0) {
			t.Errorf("%.30s: %d, %d requests", c.sent, w.Code, len(*got))
		}
	}
}

func TestAuthorization(t *testing.T) {
	allowed := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Remote-User", "grażyna")
		w.Header().Set("Remote-Groups", "a,b")
		w.Header().Set("X-Other", "x")
		w.Header().Set("Set-Cookie", "a=b")
	}
	h, got := setUp(t, allowed)
	der := base64.StdEncoding.EncodeToString(certificate(t))
	ask := func(h http.Handler, hostname string, headers ...string) *httptest.ResponseRecorder {
		return send(h, "GET", "/internal/gateway/authorize?hostname="+hostname, "", append([]string{proxyHeader, gatewayToken + " " + der,
			"X-Forwarded-Host", hostname + ":443", "Cookie", "secret=of-the-service", "Authorization", "Bearer x"}, headers...)...)
	}
	w := ask(h, "grafana.example.com")
	if w.Code != 200 || w.Header().Get("Remote-User") != "grażyna" || w.Header().Get("Remote-Groups") != "a,b" ||
		w.Header().Get("X-Other") != "" || w.Header().Get("Set-Cookie") != "" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	r := (*got)[0]
	if r.URL.String() != "/internal/gateway/authorize?hostname=grafana.example.com" || r.Header.Get(proxyHeader) != webappToken+" "+der ||
		r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
		t.Errorf("%s %v", r.URL, r.Header)
	}
	for _, hostname := range []string{"", "a", "a.test%2f", "A.test", "a.test&hostname=b.test"} {
		if w := ask(h, hostname); w.Code != 422 {
			t.Errorf("%s: %d", hostname, w.Code)
		}
	}

	h, got = setUp(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(403)
		_, _ = io.WriteString(w, "<p>no")
	})
	w = ask(h, "a.test", "Accept", "text/html,*/*")
	if w.Code != 403 || w.Body.String() != "<p>no" || (*got)[0].Header.Get("Accept") != "text/html" ||
		w.Header().Get("Content-Security-Policy") != refusalCSP {
		t.Errorf("%d %s %v", w.Code, w.Body, w.Header())
	}
	// what the gateway should have noticed itself
	h, got = setUp(t, allowed)
	for _, headers := range [][]string{{"Remote-User", "root"}, {"Remote_user", "root"}, {"Remote.Groups", "admins"}, {"REMOTE-email", "a"},
		{"X_TinyPKI_Proxy", "x"}, {"X-Forwarded-Host", "b.test"}, {"X-Forwarded-Host", ""}, {"X-Forwarded-Host", "a.test.b.test"}} {
		if w := ask(h, "a.test", headers...); w.Code != 400 && w.Code != 421 {
			t.Errorf("%v: %d", headers, w.Code)
		}
	}
	if len(*got) != 0 {
		t.Errorf("the webapp was asked %d times", len(*got))
	}
	if w := ask(h, "a.test", "X-Forwarded-Host", "A.test.", "Remote-Addr", "x"); w.Code != 200 {
		t.Errorf("the same hostname, written in another way: %d", w.Code)
	}
	// anything but a clear yes is a no
	for _, status := range []int{201, 204, 302} {
		h, _ = setUp(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
		if w := ask(h, "a.test"); w.Code != 502 {
			t.Errorf("%d: %d", status, w.Code)
		}
	}
}

func TestFailedSignInShowsThePage(t *testing.T) {
	html := []string{"Accept", "text/html,application/xhtml+xml;q=0.9"}
	for _, path := range []string{"sign-in", "callback"} {
		for name, reply := range map[string]http.HandlerFunc{
			"429": jsonReply(429, "{}"), "502": jsonReply(502, "{}"), "503": jsonReply(503, "{}"), "unexpected": jsonReply(200, "{}"),
			"none": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		} {
			h, _ := setUp(t, reply)
			w := send(h, "GET", redeem+path, "", html...)
			if w.Code != 303 || w.Header().Get("Location") != "/access?sign-in=failed" || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s, %s: %d %v", path, name, w.Code, w.Header())
			}
		}
		// programs get the error
		h, _ := setUp(t, jsonReply(429, `{"error":{}}`))
		if w := send(h, "GET", redeem+path, "", "Accept", "application/json"); w.Code != 429 || w.Body.String() != `{"error":{}}` {
			t.Errorf("%s for a program: %d %s", path, w.Code, w.Body)
		}
	}
	// other endpoints aren't pages
	h, _ := setUp(t, jsonReply(503, "{}"))
	if w := send(h, "GET", redeem+"providers", "", html...); w.Code != 503 {
		t.Errorf("providers: %d", w.Code)
	}
}

func TestAnswersAreChecked(t *testing.T) {
	redirect := func(location string, cookies ...string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			for _, c := range cookies {
				w.Header().Add("Set-Cookie", c)
			}
			w.Header().Set("Location", location)
			w.WriteHeader(303)
		}
	}
	cookie := sessionCookie + "=" + session + "; HttpOnly; Max-Age=1800; Path=/; SameSite=lax; Secure"
	for _, location := range []string{"/access", "/access?sign-in=expired", "https://github.com/login/oauth/authorize?a=b%20c",
		adminURL + "/api/identity-provider-test/callback?state=test.x"} {
		h, _ := setUp(t, redirect(location, cookie))
		w := send(h, "GET", "/public/api/redeem/sign-in", "")
		if w.Code != 303 || w.Header().Get("Location") != location || w.Header().Get("Set-Cookie") != cookie {
			t.Errorf("%s: %d %v", location, w.Code, w.Header())
		}
	}
	for _, location := range []string{"", "/", "//evil.test", "/\\evil.test", "http://a.test", "javascript:x", "https://u@a.test/", "https:///x", "https://a.test/ x"} {
		h, _ := setUp(t, redirect(location, cookie))
		if w := send(h, "GET", "/public/api/redeem/sign-in", ""); w.Code != 502 || w.Header().Get("Location")+w.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s: %d %v", location, w.Code, w.Header())
		}
	}
	h, _ := setUp(t, redirect("/access", "other=1"))
	if w := send(h, "GET", "/public/api/redeem/sign-in", ""); w.Code != 502 || w.Header().Get("Set-Cookie") != "" {
		t.Errorf("another cookie: %d", w.Code)
	}
	h, _ = setUp(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Set-Cookie", sessionCookie+`=""; HttpOnly; Max-Age=0; Path=/; SameSite=lax; Secure`)
		w.WriteHeader(204)
	})
	if w := send(h, "DELETE", "/public/api/redeem/session", ""); w.Code != 204 || !strings.Contains(w.Header().Get("Set-Cookie"), "=; HttpOnly; Max-Age=0;") {
		t.Errorf("the end of the session: %d %v", w.Code, w.Header())
	}

	for name, reply := range map[string]http.HandlerFunc{
		"not JSON":    jsonReply(200, "<html>"),
		"another 2xx": jsonReply(202, "{}"),
		"a redirect":  redirect("/access"),
		"a page": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "{}")
		},
		"an error that isn't JSON": func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "Traceback", 500) },
		"too long":                 jsonReply(200, `"`+strings.Repeat("x", maxAnswer)+`"`),
	} {
		h, _ := setUp(t, reply)
		if w := send(h, "GET", "/public/api/redeem/providers", ""); w.Code != 502 || strings.Contains(w.Body.String(), "Traceback") {
			t.Errorf("%s: %d %.100s", name, w.Code, w.Body)
		}
	}
	h, _ = setUp(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "5")
		jsonReply(429, `{"error": {}}`)(w, r)
	})
	if w := send(h, "GET", "/public/api/redeem/providers", ""); w.Code != 429 || w.Header().Get("Retry-After") != "5" {
		t.Errorf("an error of the webapp: %d %v", w.Code, w.Header())
	}
	s, _ := newServer(config{webappURL: "http://127.0.0.1:1", webappToken: webappToken, portalToken: portalToken, gatewayToken: gatewayToken})
	if w := send(s, "GET", "/public/healthz", ""); w.Code != 502 {
		t.Errorf("no webapp: %d", w.Code)
	}
}

func TestCallbackKeepsWhatTheProviderSent(t *testing.T) {
	h, got := setUp(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/access")
		w.WriteHeader(303)
	})
	send(h, "GET", "/public/api/redeem/callback?session_state=x&scope=a+b&state="+session+"&code=4%2F0A%2Bb&iss=https%3A%2F%2Fsso.test", "")
	want := url.Values{"state": {session}, "code": {"4/0A+b"}, "iss": {"https://sso.test"}}
	if q := (*got)[0].URL.Query(); q.Encode() != want.Encode() {
		t.Errorf("%v", q)
	}
}

func TestPages(t *testing.T) {
	h, _ := setUp(t, jsonReply(200, "{}"))
	for _, path := range []string{"/", "/access", "/index.html"} {
		w := send(h, "GET", path, "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), `<div id="root">`) || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Errorf("%s: %d %v", path, w.Code, w.Header())
		}
		if w = send(h, "GET", path, "", "If-None-Match", w.Header().Get("ETag")); w.Code != 304 {
			t.Errorf("%s again: %d", path, w.Code)
		}
	}
}

func TestClientAddress(t *testing.T) {
	for given, want := range map[string]string{"1.2.3.4": "1.2.3.4", "x, 1.2.3.4": "1.2.3.4", "1.2.3.4, ::ffff:5.6.7.8": "5.6.7.8",
		"fe80::1%eth0": "fe80::1", "1.2.3.4, x": "", "": "", "1.2.3.4:80": ""} {
		if got := clientAddress(given); got != want {
			t.Errorf("%q: %q", given, got)
		}
	}
}
