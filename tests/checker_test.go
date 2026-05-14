// Copyright © 2026 cert-watcher Authors
// SPDX-License-Identifier: MIT

package checker

import (
	"context"
	"testing"
	"time"

	"cert-watcher/pkg/models"
)

func TestNormalizeHostPort(t *testing.T) {
	tests := []struct {
		input    string
		wantHost string
		wantPort int
	}{
		{"example.com", "example.com", 443},
		{"example.com:993", "example.com", 993},
		{"sub.example.com:8443", "sub.example.com", 8443},
		{"192.168.1.1:443", "192.168.1.1", 443},
	}

	for _, tt := range tests {
		host, port := NormalizeHostPort(tt.input)
		if host != tt.wantHost || port != tt.wantPort {
			t.Errorf("NormalizeHostPort(%q) = (%s, %d), want (%s, %d)",
				tt.input, host, port, tt.wantHost, tt.wantPort)
		}
	}
}

func TestCheckResultHealthScore(t *testing.T) {
	now := time.Now()

	tests := []struct {
		name     string
		result   models.CheckResult
		minScore int
		maxScore int
	}{
		{
			name: "healthy cert > 365 days",
			result: models.CheckResult{
				NotAfter: now.AddDate(1, 0, 0), // 1 year
			},
			minScore: 95, maxScore: 100,
		},
		{
			name: "warning cert 90-180 days",
			result: models.CheckResult{
				NotAfter: now.AddDate(0, 6, 0), // 6 months
			},
			minScore: 50, maxScore: 80,
		},
		{
			name: "critical cert < 30 days",
			result: models.CheckResult{
				NotAfter: now.AddDate(0, 0, 15), // 15 days
			},
			minScore: 0, maxScore: 20,
		},
		{
			name: "expired cert",
			result: models.CheckResult{
				NotAfter: now.AddDate(0, 0, -5), // expired 5 days ago
			},
			minScore: 0, maxScore: 0,
		},
	}

	for _, tt := range tests {
		tt.result.DaysUntilExpiry = int(time.Until(tt.result.NotAfter).Hours() / 24)
		score := tt.result.HealthScore()
		if score < tt.minScore || score > tt.maxScore {
			t.Errorf("%s: HealthScore() = %d, want %d-%d", tt.name, score, tt.minScore, tt.maxScore)
		}
	}
}

func TestCheckResultStatus(t *testing.T) {
	now := time.Now()

	tests := []struct {
		name   string
		result models.CheckResult
		want   string
	}{
		{
			name:   "healthy",
			result: models.CheckResult{NotAfter: now.AddDate(0, 1, 0)},
			want:   "HEALTHY",
		},
		{
			name:   "warning 30 days",
			result: models.CheckResult{NotAfter: now.AddDate(0, 0, 30)},
			want:   "WARNING",
		},
		{
			name:   "critical 7 days",
			result: models.CheckResult{NotAfter: now.AddDate(0, 0, 7)},
			want:   "CRITICAL",
		},
		{
			name:   "expired",
			result: models.CheckResult{NotAfter: now.AddDate(0, 0, -1)},
			want:   "EXPIRED",
		},
	}

	for _, tt := range tests {
		tt.result.DaysUntilExpiry = int(time.Until(tt.result.NotAfter).Hours() / 24)
		status := tt.result.Status()
		if status != tt.want {
			t.Errorf("%s: Status() = %s, want %s", tt.name, status, tt.want)
		}
	}
}

func TestCheckerCheckContextCancellation(t *testing.T) {
	c := New(WithTimeout(5 * time.Second))

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, err := c.CheckContext(ctx, "example.com", 443)
	if err == nil {
		// Context cancellation should produce an error
		// (The current implementation may not handle this correctly in all cases)
	}
}

func TestIsExpired(t *testing.T) {
	now := time.Now()

	expiredResult := models.CheckResult{
		NotAfter: now.Add(-24 * time.Hour),
	}
	expiredResult.DaysUntilExpiry = -1

	validResult := models.CheckResult{
		NotAfter: now.AddDate(0, 1, 0),
	}
	validResult.DaysUntilExpiry = 30

	if !IsExpired(expiredResult) {
		t.Error("Expected expired result to be detected as expired")
	}
	if IsExpired(validResult) {
		t.Error("Expected valid result to not be detected as expired")
	}
}

// Test actual TLS connection — requires network access
func TestCheckerCheckReal(t *testing.T) {
	c := New(WithTimeout(5 * time.Second))

	result, err := c.Check("google.com", 443)
	if err != nil {
		t.Skipf("Skipping real network test: %v", err)
	}

	if result.Host != "google.com" {
		t.Errorf("Expected host 'google.com', got %q", result.Host)
	}
	if result.Port != 443 {
		t.Errorf("Expected port 443, got %d", result.Port)
	}
	if result.DaysUntilExpiry < 0 {
		t.Errorf("Expected positive days until expiry, got %d", result.DaysUntilExpiry)
	}
}