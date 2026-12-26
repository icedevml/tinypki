package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func pemReply(content string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("X-Time-Generated", "2026-01-01T00:00:00+00:00")
		_, _ = io.WriteString(w, content)
	}
}

func TestDocuments(t *testing.T) {
	content := "first"
	h, got := setUp(t, func(w http.ResponseWriter, r *http.Request) { pemReply(content)(w, r) })
	for _, content = range []string{"first", "second", "second"} {
		w := send(h, "GET", "/public/api/roots.pem", "")
		if w.Code != 200 || w.Body.String() != content || w.Header().Get("Content-Type") != "application/x-pem-file" ||
			w.Header().Get("Content-Length") != fmt.Sprint(len(content)) || w.Header().Get("X-Time-Generated") == "" {
			t.Errorf("%s: %d %q %v", content, w.Code, w.Body, w.Header())
		}
	}
	if len(*got) != 3 {
		t.Errorf("an old answer was used: %d requests", len(*got))
	}
	if w := send(h, "GET", "/public/api/crl", ""); w.Header().Get("Content-Type") != "application/pkix-crl" {
		t.Errorf("CRL: %d %v", w.Code, w.Header())
	}
	h, _ = setUp(t, jsonReply(502, `{"error": {"code": "STEPCA_ERROR"}}`))
	if w := send(h, "GET", "/public/api/crl", ""); w.Code != 502 || !strings.Contains(w.Body.String(), "STEPCA_ERROR") {
		t.Errorf("an error of the webapp: %d %s", w.Code, w.Body)
	}
}

func TestInterruptedDocument(t *testing.T) {
	for name, length := range map[string]string{"chunked": "", "with a length": "5000"} {
		h, _ := setUp(t, func(w http.ResponseWriter, _ *http.Request) {
			if length != "" {
				w.Header().Set("Content-Length", length)
			}
			_, _ = io.WriteString(w, strings.Repeat("x", 3000))
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		})
		if w := send(h, "GET", "/public/api/crl", ""); w.Code != 502 || w.Header().Get("Content-Type") != "application/json" {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
	}
}

func TestDocumentIsAskedForOnce(t *testing.T) {
	var asked, atOnce atomic.Int32
	h, _ := setUp(t, jsonReply(200, "{}"))
	webapp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if atOnce.Add(1) > 1 {
			t.Error("two requests at once")
		}
		time.Sleep(100 * time.Millisecond)
		atOnce.Add(-1)
		pemReply("content")(w, r)
	}))
	defer webapp.Close()
	h.(*server).webappURL = webapp.URL
	var all sync.WaitGroup
	for range 50 {
		all.Go(func() {
			if w := send(h, "GET", "/public/api/roots.pem", ""); w.Code != 200 || w.Body.String() != "content" {
				t.Errorf("%d %s", w.Code, w.Body)
			}
		})
	}
	all.Wait()
	if n := asked.Load(); n > 5 {
		t.Errorf("the webapp was asked %d times", n)
	}
}

// More clients than there are connections to the webapp ask for a file, and don't send all of the request that they announced.
func TestUnfinishedRequestsHoldNothing(t *testing.T) {
	h, _ := setUp(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".pem") {
			pemReply(strings.Repeat("x", 100_000))(w, r)
			return
		}
		jsonReply(200, "{}")(w, r)
	})
	front := httptest.NewServer(h)
	defer front.Close()
	address := strings.TrimPrefix(front.URL, "http://")
	for range 40 {
		connection, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		fmt.Fprintf(connection, "GET /public/api/roots.pem HTTP/1.1\r\nHost: x\r\n%s: %s\r\nContent-Length: 10\r\n\r\n", proxyHeader, portalToken)
	}
	time.Sleep(300 * time.Millisecond)
	for _, path := range []string{"/public/api/redeem/providers", "/public/api/intermediates.pem", "/public/api/roots.pem"} {
		r, _ := http.NewRequest("GET", front.URL+path, nil)
		r.Header.Set(proxyHeader, portalToken)
		res, err := (&http.Client{Timeout: 3 * time.Second}).Do(r)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if _, err = io.Copy(io.Discard, res.Body); err != nil || res.StatusCode != 200 {
			t.Errorf("%s: %d %v", path, res.StatusCode, err)
		}
		res.Body.Close()
	}
}

func TestCompressedFiles(t *testing.T) {
	h, _ := setUp(t, jsonReply(200, "{}"))
	h.(*server).files.byPath["/assets/a.js"] = file{content: []byte("original"), kind: fileTypes[".js"], tag: "t", brotli: []byte("small")}
	h.(*server).files.byPath["/assets/b.js"] = file{content: []byte("original"), kind: fileTypes[".js"], tag: "t"}
	for accept, want := range map[string]string{"": "original", "gzip, deflate, br, zstd": "small", "BR": "small", "br;q=1.0, gzip": "small",
		"gzip, br;q=0": "original", "br; q=0.000": "original", "gzip": "original", "*": "original", "brotli, xbr": "original"} {
		w := send(h, "GET", "/assets/a.js", "", "Accept-Encoding", accept)
		encoding, tag := "", `"t"`
		if want == "small" {
			encoding, tag = "br", `"t-br"`
		}
		if w.Body.String() != want || w.Header().Get("Content-Encoding") != encoding || w.Header().Get("ETag") != tag ||
			w.Header().Get("Vary") != "Accept-Encoding" || w.Header().Get("Content-Type") != fileTypes[".js"] {
			t.Errorf("%q: %q %v", accept, w.Body, w.Header())
		}
	}
	if w := send(h, "GET", "/assets/b.js", "", "Accept-Encoding", "br"); w.Body.String() != "original" || w.Header().Get("Content-Encoding") != "" {
		t.Errorf("a file that isn't compressed: %q %v", w.Body, w.Header())
	}
	if w := send(h, "GET", "/assets/a.js.br", ""); w.Code != 404 {
		t.Errorf("the compressed file itself: %d", w.Code)
	}
}
