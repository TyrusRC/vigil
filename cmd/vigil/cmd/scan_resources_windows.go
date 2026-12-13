//go:build windows

package cmd

// lowerPriority is a no-op on Windows.
func lowerPriority(int) error { return nil }
