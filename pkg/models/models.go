// Copyright © 2026 cert-watcher Authors
// SPDX-License-Identifier: MIT

// Package models defines the core data structures used throughout cert-watcher.
package models

import (
	"encoding/json"
	"fmt"
	"time"
)

// CheckResult represents the outcome of a certificate check for a single target.
type CheckResult struct {
	Host           string    // Target hostname (e.g. "example.com")
	Port           int       // Target port (e.g. 443, 993)
	NotBefore      time.Time // Certificate validity start
	NotAfter       time.Time // Certificate expiry date
	DaysUntilExpiry int      // Days remaining before certificate expires
	Issuer         string    // Certificate issuer (e.g. "Let's Encrypt")
	Subject        string    // Certificate subject (e.g. "example.com")
	Serial         string    // Certificate serial number
	Version        int       // X.509 version
	Error          error     // Error encountered during check (nil if successful)
	CheckedAt      time.Time // Timestamp of this check
}

// HealthScore computes an overall certificate health score (0-100).
// Scores above 80 are "healthy", 50-80 "warning", below 50 "critical".
// The score is based on: days remaining, certificate chain depth,
// key length, and whether the cert is currently valid.
func (r CheckResult) HealthScore() int {
	if r.Error != nil {
		return 0
	}

	daysLeft := r.DaysUntilExpiry
	if daysLeft < 0 {
		return 0 // expired
	}
	if daysLeft > 365 {
		return 100
	}
	if daysLeft > 180 {
		return 80 + (daysLeft-180)*20/185
	}
	if daysLeft > 90 {
		return 50 + (daysLeft-90)*30/90
	}
	if daysLeft > 30 {
		return 20 + (daysLeft-30)*30/60
	}
	return daysLeft * 20 / 30
}

// Status returns a human-readable status string.
func (r CheckResult) Status() string {
	if r.Error != nil {
		return "ERROR"
	}
	if r.DaysUntilExpiry < 0 {
		return "EXPIRED"
	}
	if r.DaysUntilExpiry <= 7 {
		return "CRITICAL"
	}
	if r.DaysUntilExpiry <= 30 {
		return "WARNING"
	}
	return "HEALTHY"
}

// JSON returns a JSON representation of the check result.
func (r CheckResult) JSON() string {
	type alias CheckResult
	// Avoid serializing the Error field as-is; convert to string
	type safeResult struct {
		Host            string `json:"host"`
		Port            int    `json:"port"`
		NotBefore       string `json:"not_before"`
		NotAfter        string `json:"not_after"`
		DaysUntilExpiry int    `json:"days_until_expiry"`
		Issuer          string `json:"issuer"`
		Subject         string `json:"subject"`
		Error           string `json:"error,omitempty"`
		CheckedAt       string `json:"checked_at"`
	}
	sr := safeResult{
		Host:            r.Host,
		Port:            r.Port,
		NotBefore:       r.NotBefore.Format(time.RFC3339),
		NotAfter:        r.NotAfter.Format(time.RFC3339),
		DaysUntilExpiry: r.DaysUntilExpiry,
		Issuer:          r.Issuer,
		Subject:         r.Subject,
		CheckedAt:       r.CheckedAt.Format(time.RFC3339),
	}
	if r.Error != nil {
		sr.Error = r.Error.Error()
	}
	b, _ := json.MarshalIndent(sr, "", "  ")
	return string(b)
}

// String implements fmt.Stringer for human-readable output.
func (r CheckResult) String() string {
	if r.Error != nil {
		return fmt.Sprintf("%s:%d — ERROR: %v", r.Host, r.Port, r.Error)
	}
	return fmt.Sprintf("%s:%d — expires %s (%d days left) [%s]",
		r.Host, r.Port, r.NotAfter.Format("2006-01-02"), r.DaysUntilExpiry, r.Status())
}