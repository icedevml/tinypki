// The only part of TinyPKI that the Internet-facing reverse proxies can connect to.
//
// It serves the portal's static files, and passes on what the extranet needs of the webapp's API and nothing else: see
// endpoints.go for the list. Requests aren't forwarded. A new one is made of the values that were checked here, so
// whatever else a client sent never reaches the webapp; answers are checked in the same way. It keeps no state, decides
// nothing about access, and uses only Go's standard library.
//
//	browser -> caddy-portal --(portal's token)---> dmz --(extranet's token)--> webapp
//	browser -> gateway -------(gateway's token)--> dmz --(extranet's token)--> webapp   may this certificate use this service?
//	anybody -> caddy-http -----(no token)--------> dmz --(extranet's token)--> webapp   only the CRL
//
// `dmz acme` runs another service of the intranet, which passes on nothing but ACME to Step CA: see acme.go.
package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

const listenAddress = ":8080"

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func env(name string) string {
	value := os.Getenv(name)
	if value == "" {
		fail("%s must be set", name)
	}
	return value
}

// Tokens come from files only: environment variables are shown by `docker inspect`.
func tokenFrom(name string) string {
	content, err := os.ReadFile(env(name))
	if err != nil {
		fail("%s: %v", name, err)
	}
	token := strings.TrimSpace(string(content))
	if len(token) < 16 || strings.ContainsAny(token, " \t\r\n") {
		fail("%s: a token has at least 16 characters and no whitespace", name)
	}
	return token
}

func healthcheck() {
	client := http.Client{Timeout: 3 * time.Second}
	res, err := client.Get("http://127.0.0.1" + listenAddress + "/healthz")
	if err != nil {
		fail("%v", err)
	}
	if res.StatusCode != http.StatusOK {
		fail("HTTP %d", res.StatusCode)
	}
}

func main() {
	isACME := false

	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "healthcheck":
			healthcheck()
			return
		case "endpoints":
			// compared with the webapp's own description by the end-to-end tests
			_ = json.NewEncoder(os.Stdout).Encode(describeEndpoints())
			return
		case "acme":
			// another service with the same program, see acme.go
			isACME = true
		default:
			fail("usage: dmz [acme | healthcheck | endpoints]")
		}
	}

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	var handler http.Handler

	if isACME {
		handler = newACMEServer(strings.TrimSuffix(env("DMZ_ACME_URL"), "/"), env("DMZ_ACME_ROOT_FILE"))
	} else {
		extranet, err := newServer(config{
			webappURL:    strings.TrimSuffix(env("DMZ_WEBAPP_URL"), "/"),
			adminURL:     strings.TrimSuffix(os.Getenv("DMZ_ADMIN_URL"), "/"),
			webappToken:  tokenFrom("DMZ_WEBAPP_TOKEN_FILE"),
			portalToken:  tokenFrom("DMZ_PORTAL_TOKEN_FILE"),
			gatewayToken: tokenFrom("DMZ_GATEWAY_TOKEN_FILE"),
		})
		if err != nil {
			fail("%v", err)
		}
		handler = extranet
	}

	server := &http.Server{
		Addr:              listenAddress,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	slog.Info("Listening", "address", listenAddress)
	fail("%v", server.ListenAndServe())
}
