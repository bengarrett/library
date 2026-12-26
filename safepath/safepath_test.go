package safepath_test

import (
	"path/filepath"
	"testing"

	"github.com/bengarrett/library/safepath"
)

func TestClean(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{".", ""},
		{"..", ""},
		{"../evil", ""},
		{"a/../../evil", ""},
		{"/abs/file.txt", filepath.FromSlash("abs/file.txt")},
		{`dir\sub\file.txt`, filepath.FromSlash("dir/sub/file.txt")},
		{"dir/./file.txt", filepath.FromSlash("dir/file.txt")},
		{"foo\x00bar", ""},
		{`C:\foo\bar`, ""},
		{"c:/foo", ""},
	}
	for _, tc := range cases {
		if got := safepath.Clean(tc.in); got != tc.want {
			t.Errorf("Clean(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
