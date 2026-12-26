// Package safepath normalizes archive and disk-image entry paths into safe relative paths.
package safepath

import (
	"path"
	"path/filepath"
	"strings"
)

// Clean converts backslashes to slashes, cleans the path, strips leading slashes,
// and returns an empty string if the result is empty, ".", contains a NUL byte,
// starts with a Windows drive prefix, or escapes upward.
func Clean(name string) string {
	if strings.ContainsRune(name, 0) {
		return ""
	}
	full := strings.ReplaceAll(name, "\\", "/")
	if hasDrive(full) {
		return ""
	}
	full = path.Clean(full)
	full = strings.TrimLeft(full, "/")
	if full == "" || full == "." || full == ".." || strings.HasPrefix(full, "../") {
		return ""
	}
	return filepath.FromSlash(full)
}

func hasDrive(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
