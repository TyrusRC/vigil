// Package scanstore persists every scan — its tool runs, findings and rendered
// reports — in one SQLite database shared by all scans, so scanning many
// targets leaves one file instead of one directory of artifacts per scan.
package scanstore
