// Package testdata finds the fixtures under the repository's testdata directory, so the
// tests of every package share them.
package testdata

import (
	"path/filepath"
	"runtime"
)

// Path is the absolute path of elem under the repository's testdata directory; with no
// element it is the directory itself.
func Path(elem ...string) string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		panic("testdata: cannot find the testdata directory")
	}
	return filepath.Join(append([]string{filepath.Dir(file)}, elem...)...)
}
