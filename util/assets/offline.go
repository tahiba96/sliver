package assets

import (
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// offlineTransport serves every request from a directory of pre-fetched files, by the
// file name in the URL. The Nix build runs the packer with it: each file is pinned
// there by its hash, so the packer needs no network, and a changed upstream fails at
// that file, by name.
type offlineTransport struct {
	dir string
}

func (t offlineTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	name := path.Base(req.URL.Path)
	// After this, name is one path element: path.Base returns these three, and only
	// these, when the last element is no file name, and ".." would open the parent.
	// It does not split on a backslash, which is a separator on Windows, so none may
	// be left in the name.
	if name == "/" || name == "." || name == ".." || strings.Contains(name, `\`) {
		return nil, fmt.Errorf("offline asset: no file name in %s", req.URL)
	}

	filePath := filepath.Join(t.dir, name)
	file, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("offline asset: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("offline asset: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, fmt.Errorf("offline asset: %s is not a regular file", filePath)
	}

	return &http.Response{
		Status:        http.StatusText(http.StatusOK),
		StatusCode:    http.StatusOK,
		Header:        make(http.Header),
		Body:          file,
		ContentLength: info.Size(),
		Request:       req,
	}, nil
}
