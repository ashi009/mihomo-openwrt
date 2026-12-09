package bundle

import (
	"errors"
	"io/fs"

	"github.com/metacubex/mihomo/component/resource"
)

var errDisabled = errors.New("7z rule bundles are disabled in this build")

func MakeBundleFile(path string) resource.BundleFile {
	if path == "" {
		return nil
	}
	return func() (fs.File, error) {
		return Open(path)
	}
}

func Open(string) (fs.File, error) {
	return nil, errDisabled
}
