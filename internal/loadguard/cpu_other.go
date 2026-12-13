//go:build !linux && !darwin

package loadguard

func newProbe() probe { return nil }
