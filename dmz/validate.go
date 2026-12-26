package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Every check returns the value to pass on, which can be written differently from what was received.
type check func(string) (string, error)

func pattern(expression string, maxLength int) check {
	compiled := regexp.MustCompile(`\A(?:` + expression + `)\z`)
	return func(value string) (string, error) {
		if len(value) > maxLength || !compiled.MatchString(value) {
			return "", errors.New("Incorrect format.")
		}
		return value, nil
	}
}

var (
	checkRedeemCode = pattern(`[A-Z0-9]{4}(-[A-Z0-9]{4}){4}`, 24)
	// JWE Compact Serialization
	checkToken    = pattern(`[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){4}`, 4096)
	checkStep     = pattern(`[0-9a-f]{16}`, 16)
	checkCode     = pattern(`[0-9]{6}`, 6)
	checkBoolean  = pattern(`true|false`, 5)
	checkSession  = pattern(`[A-Za-z0-9_-]{43}`, 43)
	checkHostname = pattern(`[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+`, 253)
	// what TinyPKI sent to the identity provider; "test." marks an administrator's test
	checkState = pattern(`(test\.)?[A-Za-z0-9_-]{43}`, 48)
	// RFC 6749: printable ASCII
	checkProviderCode  = pattern(`[\x20-\x7e]+`, 8192)
	checkProviderError = pattern(`[\x20-\x7e]+`, 256)
	checkIssuer        = pattern(`https?://[\x21-\x7e]+`, 1024)
)

// Names that administrators choose, of blueprints and identity providers.
func checkName(value string) (string, error) {
	if value == "" || !utf8.ValidString(value) || utf8.RuneCountInString(value) > 256 {
		return "", errors.New("Incorrect name.")
	}
	for _, r := range value {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return "", errors.New("Incorrect name.")
		}
	}
	return value, nil
}

const maxCSRSize = 32 << 10

// A PKCS#10 request with a key and a signature that TinyPKI can use, encoded anew. Whether its names and its algorithm are
// the ones that belong to the invitation is checked by the webapp.
func checkCSR(value string) (string, error) {
	if len(value) > maxCSRSize {
		return "", errors.New("The CSR is too long.")
	}
	block, rest := pem.Decode([]byte(value))
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") ||
		len(strings.TrimSpace(string(rest))) > 0 {
		return "", errors.New("The CSR isn't in the PEM format.")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", errors.New("The CSR can't be read.")
	}

	switch key := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		// The webapp accepts no longer keys either. Whoever sends the CSR chooses what verifying its signature costs, and nothing
		// limits the number of requests yet: 8192 bits and a large exponent take nearly 10 times as long as the most allowed here
		if key.N.BitLen() < 2048 || key.N.BitLen() > 4096 {
			return "", errors.New("The CSR's key must have between 2048 and 4096 bits.")
		}
		if key.E != 65537 {
			return "", errors.New("The public exponent of the CSR's key must be 65537.")
		}
	case *ecdsa.PublicKey, ed25519.PublicKey:
	default:
		return "", errors.New("The CSR's key is of an unsupported type.")
	}

	switch csr.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512, x509.PureEd25519:
	default:
		return "", errors.New("The CSR is signed with an unsupported algorithm.")
	}

	if csr.CheckSignature() != nil {
		return "", errors.New("The CSR's signature is incorrect.")
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})), nil
}

// what Caddy leaves in place of a certificate that wasn't presented, in some versions
const caddyPlaceholder = "{http.request.tls.client.certificate_der_base64}"

// The certificate that the reverse proxy verified: Base64 DER (Caddy) or URL-encoded PEM (nginx). Returned as Base64 DER,
// empty if the client presented none.
func checkCertificate(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || value == caddyPlaceholder {
		return "", nil
	}

	incorrect := errors.New("The certificate can't be read.")
	if len(value) > 64<<10 {
		return "", incorrect
	}

	var der []byte
	if strings.Contains(value, "%") {
		text, err := url.PathUnescape(value)
		if err != nil {
			return "", incorrect
		}
		block, _ := pem.Decode([]byte(text))
		if block == nil || block.Type != "CERTIFICATE" {
			return "", incorrect
		}
		der = block.Bytes
	} else {
		var err error
		if der, err = base64.StdEncoding.Strict().DecodeString(value); err != nil {
			return "", incorrect
		}
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", incorrect
	}
	return base64.StdEncoding.EncodeToString(cert.Raw), nil
}

// The last entry of X-Forwarded-For, which the reverse proxy added itself.
func clientAddress(header string) string {
	address, err := netip.ParseAddr(strings.TrimSpace(header[strings.LastIndex(header, ",")+1:]))
	if err != nil {
		return ""
	}
	return address.Unmap().WithZone("").String()
}

// Where the webapp may send browsers: back to the portal, to an identity provider, or on to the panel after a test.
func checkLocation(value, adminURL string) error {
	if value == "/access" || value == "/access?sign-in=expired" {
		return nil
	}
	if len(value) > 32<<10 {
		return errors.New("too long")
	}
	for _, c := range []byte(value) {
		if c <= 0x20 || c >= 0x7f || c == '\\' {
			return errors.New("incorrect characters")
		}
	}
	if adminURL != "" && strings.HasPrefix(value, adminURL+"/api/identity-provider-test/callback?") {
		return nil
	}
	target, err := url.Parse(value)
	if err != nil || target.Scheme != "https" || target.Host == "" || target.User != nil {
		return errors.New("not an address of an identity provider")
	}
	return nil
}
