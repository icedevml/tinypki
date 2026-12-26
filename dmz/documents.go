package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// The CRL or a file with the CA's certificates. Anybody can ask for these, without a limit, and a CRL can be long, so:
//   - it's read from the webapp completely before anything is sent. A client that reads slowly, or doesn't finish its request,
//     then keeps none of the connections to the webapp, and what the webapp didn't finish is an error and not a shorter CRL;
//   - one request at a time asks the webapp, for all that wait, and there is one copy in memory, however many clients read it.
type document struct {
	turn chan struct{} // whoever has put something in may use the rest

	asked   time.Time
	header  http.Header
	content []byte
}

// As client.Do(out), but the answer is complete.
func (d *document) get(client *http.Client, out *http.Request) (*http.Response, error) {
	arrived := time.Now()
	select {
	case d.turn <- struct{}{}:
		defer func() { <-d.turn }()
	case <-out.Context().Done():
		return nil, fmt.Errorf("waiting for another request's answer: %w", out.Context().Err())
	}

	// never one that is older than the request
	if !d.asked.After(arrived) {
		asked := time.Now()
		res, err := client.Do(out)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		content, err := io.ReadAll(io.LimitReader(res.Body, maxDocument+1))
		if err != nil {
			return nil, err
		}
		if len(content) > maxDocument {
			return nil, errors.New("the answer is too long")
		}
		if res.StatusCode != http.StatusOK {
			return complete(res.StatusCode, res.Header, content), nil
		}
		if bytes.Equal(content, d.content) {
			// slow clients may still be reading this one
			content = d.content
		}
		d.asked, d.header, d.content = asked, res.Header, content
	}
	return complete(http.StatusOK, d.header, d.content), nil
}

func complete(status int, header http.Header, content []byte) *http.Response {
	return &http.Response{StatusCode: status, Header: header, ContentLength: int64(len(content)),
		Body: io.NopCloser(bytes.NewReader(content))}
}
