package provenance

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"testing"
)

func TestReleaseMetadata(t *testing.T) {
	for _, name := range []string{"README.txt", "../README.txt", "portal.cdx.json/../../"} {
		if _, err := Read(name); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(name, err)
		}
	}
	if !Available() {
		t.Skip("run make build to generate embedded metadata")
	}
	b, err := Read(SBOM)
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		BomFormat, SpecVersion string
		Components             []struct{ Name, Version, Purl string }
	}
	if err := json.Unmarshal(b, &bom); err != nil || bom.BomFormat != "CycloneDX" || bom.SpecVersion != "1.6" {
		t.Fatal("invalid inventory", err)
	}
	text, err := Read(Notices)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for _, lib := range bom.Components {
		if lib.Name == "" || lib.Purl == "" || lib.Version == "" || seen[lib.Purl] || !bytes.Contains(text, []byte(lib.Purl)) {
			t.Fatal("missing or duplicate dependency", lib)
		}
		seen[lib.Purl] = true
	}
	for _, name := range []string{"@fontsource-variable/noto-sans-sc", "SIL OPEN FONT LICENSE", "golang.org/x/crypto", "@xterm/xterm", "github.com/pkg/sftp", "@uiw/react-codemirror", "Aleksey Kravchenko"} {
		if !bytes.Contains(text, []byte(name)) {
			t.Fatal("notice missing", name)
		}
	}
}
