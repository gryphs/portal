// Package web serves only embedded frontend assets. It never falls back to
// the host filesystem or exposes a directory listing.
package web

import (
	"compress/gzip"
	"embed"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
)

//go:embed all:static
var content embed.FS

func Handler() (http.Handler, error) {
	files, err := fs.Sub(content, "static/build")
	if err != nil {
		return nil, err
	}
	if _, err := fs.Stat(files, "index.html"); err != nil {
		return nil, errors.New("frontend assets missing: run make build")
	}
	return serve(files), nil
}

// Portal is also deployed on minimal hosts without a MIME database.
var mediaTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".svg":   "image/svg+xml",
	".woff2": "font/woff2",
	".wasm":  "application/wasm",
}

func acceptsGzip(values []string) bool {
	wildcard := false
	for _, value := range values {
		for part := range strings.SplitSeq(value, ",") {
			name, param, withParam := strings.Cut(strings.ToLower(strings.TrimSpace(part)), ";")
			ok := true
			if withParam {
				k, v, has := strings.Cut(param, "=")
				q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				ok = has && strings.TrimSpace(k) == "q" && err == nil && q > 0 && q <= 1
			}
			switch strings.TrimSpace(name) {
			case "gzip":
				return ok
			case "*":
				wildcard = ok
			}
		}
	}
	return wildcard
}

func serve(files fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "" {
			name = "index.html"
		}
		kind := mediaTypes[path.Ext(name)]
		asset := strings.HasPrefix(name, "assets/")
		if !fs.ValidPath(name) || kind == "" || (name != "index.html" && name != "portal.svg" && (!asset || path.Dir(name) != "assets" || strings.HasPrefix(path.Base(name), "."))) {
			http.NotFound(w, r)
			return
		}
		var f fs.File
		if asset && (strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".css")) {
			f, _ = files.Open(name + ".gz")
		}
		encoded := f != nil
		if !encoded {
			var err error
			f, err = files.Open(name)
			if err != nil {
				http.NotFound(w, r)
				return
			}
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		size := info.Size()
		reader := io.Reader(f)
		h := w.Header()
		if encoded {
			h.Add("Vary", "Accept-Encoding")
			if acceptsGzip(r.Header.Values("Accept-Encoding")) {
				h.Set("Content-Encoding", "gzip")
			} else {
				// Single-member gzip stores the original byte count in its
				// trailer. Release assets are trusted build output below 4 GiB.
				var trailer [4]byte
				at, ok := f.(io.ReaderAt)
				if !ok || size < 18 {
					http.Error(w, "invalid asset", 500)
					return
				}
				if _, err := at.ReadAt(trailer[:], size-4); err != nil {
					http.Error(w, "invalid asset", 500)
					return
				}
				size = int64(binary.LittleEndian.Uint32(trailer[:]))
				if r.Method == http.MethodGet {
					unpacked, err := gzip.NewReader(f)
					if err != nil {
						http.Error(w, "invalid asset", 500)
						return
					}
					defer unpacked.Close()
					reader = unpacked
				}
			}
		}
		// Only the two self-contained workers may compile WASM. zstddec
		// reads its embedded module via a data URL. Neither can reach a host.
		if strings.HasSuffix(name, ".js") {
			switch {
			case strings.HasPrefix(name, "assets/login.worker-"):
				h.Set("Content-Security-Policy", "default-src 'none'; connect-src 'none'; base-uri 'none'; frame-ancestors 'none'")
			case strings.HasPrefix(name, "assets/checksum.worker-"):
				h.Set("Content-Security-Policy", "default-src 'none'; script-src 'wasm-unsafe-eval'; connect-src 'none'; base-uri 'none'; frame-ancestors 'none'")
			case strings.HasPrefix(name, "assets/terminal.worker-"):
				h.Set("Content-Security-Policy", "default-src 'none'; script-src 'wasm-unsafe-eval'; connect-src data:; base-uri 'none'; frame-ancestors 'none'")
			}
		}
		h.Set("Content-Type", kind)
		h.Set("Content-Length", strconv.FormatInt(size, 10))
		if asset {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "no-store")
		}
		if r.Method == http.MethodGet {
			io.Copy(w, reader)
		}
	})
}
