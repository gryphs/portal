package web

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

func TestAssetNegotiation(t *testing.T) {
	body := strings.Repeat("console.log('Portal');\n", 100)
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := io.WriteString(zw, body); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	h := serve(fstest.MapFS{
		"index.html":           {Data: []byte("<title>Portal</title>")},
		"assets/app-abc.js.gz": {Data: b.Bytes()},
		"assets/demo.woff2":    {Data: []byte("font")},
		"assets/hidden.key":    {Data: []byte("private")},
	})
	for _, tc := range []struct {
		accept string
		zipped bool
	}{
		{"", false}, {"br", false}, {"gzip", true}, {"deflate, gzip, br", true},
		{"gZiP; q=0.1", true}, {"gzip;q=0, *", false}, {"x-gzip-disabled", false},
		{"gzip;q=invalid", false}, {"GZIP ; q=0.000", false}, {"*", true},
	} {
		for _, method := range []string{"GET", "HEAD"} {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(method, "/assets/app-abc.js", nil)
			r.Header.Set("Accept-Encoding", tc.accept)
			h.ServeHTTP(w, r)
			want := []byte(body)
			if tc.zipped {
				want = b.Bytes()
			}
			headers := w.Header()
			if w.Code != 200 || (headers.Get("Content-Encoding") == "gzip") != tc.zipped ||
				headers.Get("Vary") != "Accept-Encoding" || !strings.Contains(headers.Get("Content-Type"), "javascript") ||
				!strings.Contains(headers.Get("Cache-Control"), "immutable") || headers.Get("Content-Length") != strconv.Itoa(len(want)) {
				t.Fatalf("%s %q: %d %#v", method, tc.accept, w.Code, headers)
			}
			if method == "HEAD" {
				want = nil
			}
			if !bytes.Equal(w.Body.Bytes(), want) {
				t.Fatalf("%s %q: unexpected body", method, tc.accept)
			}
		}
	}
	for route, status := range map[string]int{
		"GET /": 200, "GET /index.html": 200, "GET /assets/demo.woff2": 200, "GET /assets": 404,
		"GET /assets/": 404, "GET /assets/hidden.key": 404, "GET /assets/app-abc.js.gz": 404,
		"GET /assets/%2e%2e/index.html": 404, "GET /nonexistent": 404, "POST /": 405,
	} {
		method, path, _ := strings.Cut(route, " ")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		if w.Code != status {
			t.Errorf("%s: %d", route, w.Code)
		}
		if path == "/" && w.Header().Get("Cache-Control") == "public" {
			t.Error("entry cached")
		}
	}
}

func TestEmbeddedReleaseAssets(t *testing.T) {
	h, err := Handler()
	if err != nil {
		t.Skip("run make frontend before testing the packed frontend")
	}
	list, err := content.ReadDir("static/build/assets")
	if err != nil {
		t.Fatal(err)
	}
	var compressed int
	for _, entry := range list {
		name := strings.TrimSuffix(entry.Name(), ".gz")
		r := httptest.NewRequest("GET", "/assets/"+name, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || w.Body.Len() == 0 || w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) {
			t.Errorf("%s returned %d, size %d", name, w.Code, w.Body.Len())
		}
		if name == entry.Name() {
			continue
		}
		compressed++
		r.Header.Set("Accept-Encoding", "gzip")
		z := httptest.NewRecorder()
		h.ServeHTTP(z, r)
		gz, err := gzip.NewReader(z.Body)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := io.ReadAll(gz)
		gz.Close()
		if err != nil || !bytes.Equal(plain, w.Body.Bytes()) {
			t.Fatal(name, "gzip mismatch", err)
		}
	}
	t.Logf("%d assets, %d precompressed", len(list), compressed)
}

func TestWorkerPolicy(t *testing.T) {
	fixtures := fstest.MapFS{
		"assets/login.worker-123.js":    {Data: []byte("worker")},
		"assets/checksum.worker-123.js": {Data: []byte("worker")},
		"assets/terminal.worker-123.js": {Data: []byte("worker")},
		"assets/app-abc.js":             {Data: []byte("app")},
		"assets/checksum.worker-a.css":  {Data: []byte("test")},
		"assets/terminal.worker-a.css":  {Data: []byte("test")},
		"index.html":                    {Data: []byte("html")},
	}
	for name := range fixtures {
		w := httptest.NewRecorder()
		w.Header().Set("Content-Security-Policy", "script-src 'self'")
		serve(fixtures).ServeHTTP(w, httptest.NewRequest("GET", "/"+name, nil))
		policy := w.Header().Get("Content-Security-Policy")
		if strings.Contains(policy, "'unsafe-eval'") || w.Code != 200 {
			t.Fatal(name, policy, w.Code)
		}
		if name == "assets/login.worker-123.js" {
			if !strings.HasPrefix(policy, "default-src 'none'; connect-src 'none';") || strings.Contains(policy, "eval") {
				t.Fatal(policy)
			}
		} else if name == "assets/checksum.worker-123.js" || name == "assets/terminal.worker-123.js" {
			connect := "connect-src 'none';"
			if name == "assets/terminal.worker-123.js" {
				connect = "connect-src data:;"
			}
			if !strings.Contains(policy, "'wasm-unsafe-eval'") || !strings.Contains(policy, connect) || strings.Contains(policy, "'self'") {
				t.Fatal(policy)
			}
		} else if policy != "script-src 'self'" {
			t.Fatal("unexpected policy", name, policy)
		}
	}
}
