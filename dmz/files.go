package main

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// The portal's build (frontend/portal). It's put here when the image is built; the repository has only a placeholder.
//
//go:embed all:portal
var portalFiles embed.FS

// 'unsafe-inline' for styles only: Ant Design injects <style> elements at runtime
const portalCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; " +
	"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

var fileTypes = map[string]string{
	".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
	".svg": "image/svg+xml", ".map": "application/json", ".woff2": "font/woff2", ".png": "image/png",
}

type file struct {
	content   []byte
	kind, tag string
}

type files struct{ byPath map[string]file }

func loadFiles() (*files, error) {
	out := &files{map[string]file{}}
	err := fs.WalkDir(portalFiles, "portal", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := portalFiles.ReadFile(name)
		if err != nil {
			return err
		}
		kind, known := fileTypes[path.Ext(name)]
		if !known {
			return errors.New("the portal has a file of an unknown type: " + name)
		}
		hash := sha256.Sum256(content)
		out.byPath[strings.TrimPrefix(name, "portal")] = file{content, kind, `"` + hex.EncodeToString(hash[:16]) + `"`}
		return nil
	})
	if _, exists := out.byPath["/index.html"]; err == nil && !exists {
		err = errors.New("the portal has no index.html")
	}
	return out, err
}

// False if there is nothing at this path. Files are looked up by their complete path, never in a file system.
func (f *files) serve(w http.ResponseWriter, r *http.Request, name string) bool {
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || name == "" || name != path.Clean(name) {
		return false
	}
	found, exists := f.byPath[name]
	cache := "no-cache"
	switch {
	case strings.HasPrefix(name, "/assets/"):
		// file names contain a hash of the content
		cache = "public, max-age=31536000, immutable"
	case strings.HasPrefix(name, "/vendor/"):
		cache = "public, max-age=86400"
	}
	if !exists {
		// the API of the panel and of Step CA, files that are gone; every other address is a page's
		for _, prefix := range []string{"/api", "/public", "/openapi.json", "/internal", "/acme", "/assets", "/vendor"} {
			if name == prefix || strings.HasPrefix(name, prefix+"/") {
				return false
			}
		}
		found = f.byPath["/index.html"]
	}
	h := w.Header()
	h.Set("Content-Security-Policy", portalCSP)
	h.Set("Content-Type", found.kind)
	h.Set("Cache-Control", cache)
	h.Set("ETag", found.tag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(found.content))
	return true
}
