// Package safepath normalizes archive and disk-image entry paths into safe relative paths.
package safepath

import (
	"path"
	"path/filepath"
	"strings"
)

// Clean converts backslashes to slashes, cleans the path, strips leading slashes,
// and returns an empty string if the result is empty, ".", or escapes upward.
func Clean(name string) string {
	full := strings.ReplaceAll(name, "\\", "/")
	full = path.Clean(full)
	full = strings.TrimLeft(full, "/")
	if full == "" || full == "." || full == ".." || strings.HasPrefix(full, "../") {
		return ""
	}
	return filepath.FromSlash(full)
}
