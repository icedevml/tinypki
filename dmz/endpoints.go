package main

import (
	"net/http"
	"sort"
)

type field struct {
	name     string
	check    check
	required bool
	// the webapp's answer if it's incorrect, where that is another one; without a message, the check's own is used
	refusal *refusal
}

type answer int

const (
	answersJSON answer = iota
	answersNothing
	answersRedirect
	answersCRL
	answersPEM
	answersAuthorization
)

type endpoint struct {
	method, path string
	query        []field
	body         []field
	// the browser's session of getting a certificate goes along
	session bool
	// the client certificate goes along, and there has to be one
	certificate bool
	answer      answer
	// for browsers: where they go when something about the request is incorrect
	otherwise string
}

type refusal struct {
	status int
	code   string
	// {"detail": ...} instead of {"error": {...}}, as the webapp does it
	detail  bool
	message string
}

var invalidToken = &refusal{status: http.StatusUnauthorized, detail: true, message: "Invalid token."}

const (
	redeem  = "/public/api/redeem/"
	crlPath = "/public/api/crl"
)

// All that the portal can use of the webapp's API.
var portalEndpoints = []endpoint{
	{method: "GET", path: "/public/healthz"},
	{method: "GET", path: crlPath, answer: answersCRL},
	{method: "GET", path: "/public/api/roots.pem", answer: answersPEM},
	{method: "GET", path: "/public/api/intermediates.pem", answer: answersPEM},
	{method: "GET", path: "/api/me", certificate: true},

	{method: "POST", path: redeem + "init", session: true, body: []field{
		{name: "redeem_code", check: checkRedeemCode, required: true}}},
	{method: "POST", path: redeem + "client-side", body: []field{
		{name: "token", check: checkToken, required: true, refusal: invalidToken},
		{name: "csr", check: checkCSR, required: true, refusal: &refusal{status: http.StatusBadRequest, code: "INVALID_REQUEST"}}}},
	{method: "POST", path: redeem + "server-side", body: []field{
		{name: "token", check: checkToken, required: true, refusal: invalidToken}}},

	{method: "GET", path: redeem + "providers"},
	{method: "GET", path: redeem + "session", session: true},
	{method: "DELETE", path: redeem + "session", session: true, answer: answersNothing},
	{method: "GET", path: redeem + "sign-in", session: true, answer: answersRedirect, query: []field{
		{name: "provider", check: checkName}, {name: "choose_account", check: checkBoolean}}},
	{method: "GET", path: redeem + "callback", session: true, answer: answersRedirect, otherwise: "/access?sign-in=expired",
		query: []field{
			{name: "state", check: checkState}, {name: "code", check: checkProviderCode},
			{name: "error", check: checkProviderError}, {name: "iss", check: checkIssuer}}},
	{method: "POST", path: redeem + "send-code", session: true, answer: answersNothing, body: []field{
		{name: "step", check: checkStep, required: true}}},
	{method: "POST", path: redeem + "verify-code", session: true, answer: answersNothing, body: []field{
		{name: "step", check: checkStep, required: true}, {name: "code", check: checkCode, required: true}}},
	{method: "POST", path: redeem + "start", session: true, body: []field{{name: "blueprint", check: checkName}}},
}

// All that the reverse proxy of the services can use.
var gatewayEndpoints = []endpoint{
	{method: "GET", path: "/internal/gateway/authorize", certificate: true, answer: answersAuthorization, query: []field{
		{name: "hostname", check: checkHostname, required: true}}},
}

type description struct {
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Query  []string `json:"query"`
	Body   []string `json:"body"`
}

func describeEndpoints() []description {
	names := func(fields []field) []string {
		out := []string{}
		for _, f := range fields {
			out = append(out, f.name)
		}
		sort.Strings(out)
		return out
	}
	out := []description{}
	for _, e := range portalEndpoints {
		out = append(out, description{e.method, e.path, names(e.query), names(e.body)})
	}
	return out
}
