// Package provenance reads the inventory compiled into this binary.
// Only the two generated public documents can be read through this API.
package provenance

import (
	"embed"
	"errors"
	"io/fs"
)

//go:embed release
var content embed.FS

const (
	SBOM    = "portal.cdx.json"
	Notices = "THIRD_PARTY_NOTICES.txt"
)

func Available() bool {
	for _, name := range []string{SBOM, Notices} {
		info, err := fs.Stat(content, "release/"+name)
		if err != nil || info.Size() == 0 {
			return false
		}
	}
	return true
}

func Read(name string) ([]byte, error) {
	if name != SBOM && name != Notices {
		return nil, fs.ErrNotExist
	}
	data, err := content.ReadFile("release/" + name)
	if err != nil {
		return nil, errors.New("release metadata missing: run make build")
	}
	return data, nil
}
