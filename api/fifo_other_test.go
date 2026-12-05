//go:build !unix

package api

import "testing"

// Without named pipes the path stays missing, which the tests that call this accept.
func mkfifo(*testing.T, string) {}
