// Copyright © 2026 cert-watcher Authors
// SPDX-License-Identifier: MIT

// Package checker implements TLS certificate checking logic.
// It connects to a target host:port, performs a TLS handshake,
// and extracts certificate metadata including expiry dates.
package checker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"

	"cert-watcher/pkg/models"
)

// Option configures a Checker instance.
type Option func(*Checker)

// WithTimeout sets the dial/handshake timeout. Default is 10 seconds.
func WithTimeout(d time.Duration) Option {
	return func(c *Checker) { c.timeout = d }
}

// WithDebug enables debug logging.
func WithDebug(enabled bool) Option {
	return func(c *Checker) { c.debug = enabled }
}

// Checker performs certificate checks against target hosts.
type Checker struct {
	timeout time.Duration
	debug   bool
}

// New creates a new Checker with the given options.
func New(opts ...Option) *Checker {
	c := &Checker{timeout: 10 * time.Second}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Check connects to host:port, performs a TLS handshake, and returns
// certificate metadata extracted from the server's certificate chain.
// It returns the leaf certificate's details, not intermediate CAs.
func (c *Checker) Check(host string, port int) (models.CheckResult, error) {
	result := models.CheckResult{
		Host:      host,
		Port:      port,
		CheckedAt: time.Now().UTC(),
	}

	// Build TLS config with empty CA pool — we just want the server's cert,
	// not verification of the chain.
	tlsCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // We only read the cert, not verify trust
		MinVersion:         tls.VersionTLS10,
	}

	// Dial with timeout
	addr := fmt.Sprintf("%s:%d", host, port)
	dialer := &net.Dialer{Timeout: c.timeout}

	conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	if err != nil {
		result.Error = fmt.Errorf("failed to connect: %w", err)
		return result, nil
	}
	defer conn.Close()

	// Read the leaf certificate from the connection state
	certs := conn.ConnectionState().Certificates
	if len(certs) == 0 {
		result.Error = fmt.Errorf("no certificates returned")
		return result, nil
	}

	leaf := certs[0]
	return c.parseCert(leaf, result)
}

// parseCert extracts metadata from an x509 certificate.
func (c *Checker) parseCert(leaf tls.Certificate, result models.CheckResult) (models.CheckResult, error) {
	// Parse the leaf certificate
	x509Cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		result.Error = fmt.Errorf("failed to parse certificate: %w", err)
		return result, nil
	}

	result.NotBefore = x509Cert.NotBefore
	result.NotAfter = x509Cert.NotAfter
	result.DaysUntilExpiry = int(time.Until(x509Cert.NotAfter).Hours() / 24)
	result.Issuer = x509Cert.Issuer.String()
	result.Subject = x509Cert.Subject.String()
	result.Serial = x509Cert.SerialNumber.String()
	result.Version = x509Cert.Version

	// Handle Subject CN if available
	if len(x509Cert.DNSNames) > 0 {
		result.Subject = x509Cert.DNSNames[0]
	}

	return result, nil
}

// CheckContext is like Check but supports context cancellation.
func (c *Checker) CheckContext(ctx context.Context, host string, port int) (models.CheckResult, error) {
	result := models.CheckResult{
		Host:      host,
		Port:      port,
		CheckedAt: time.Now().UTC(),
	}

	tlsCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
	}

	addr := fmt.Sprintf("%s:%d", host, port)

	type dialResult struct {
		conn *tls.Conn
		err  error
	}

	dialCh := make(chan dialResult, 1)
	go func() {
		conn, err := tls.Dial("tcp", addr, tlsCfg)
		dialCh <- dialResult{conn: conn, err: err}
	}()

	select {
	case <-ctx.Done():
		result.Error = ctx.Err()
		return result, nil
	case dr := <-dialCh:
		if dr.err != nil {
			result.Error = fmt.Errorf("failed to connect: %w", dr.err)
			return result, nil
		}
		defer dr.conn.Close()

		certs := dr.conn.ConnectionState().Certificates
		if len(certs) == 0 {
			result.Error = fmt.Errorf("no certificates returned")
			return result, nil
		}
		return c.parseCert(certs[0], result)
	}
}

// BatchCheck checks multiple targets concurrently.
// maxWorkers limits the number of parallel checks.
func (c *Checker) BatchCheck(targets []struct{ Host string; Port int }, maxWorkers int) []models.CheckResult {
	if maxWorkers <= 0 {
		maxWorkers = 5
	}

	sem := make(chan struct{}, maxWorkers)
	results := make([]models.CheckResult, len(targets))

	for i, t := range targets {
		sem <- struct{}{}
		go func(i int, host string, port int) {
			defer func() { <-sem }()
			r, _ := c.Check(host, port)
			results[i] = r
		}(i, t.Host, t.Port)
	}

	// Wait for all goroutines to finish
	for i := 0; i < maxWorkers; i++ {
		sem <- struct{}{}
	}

	return results
}

// IsExpired returns true if the certificate has expired.
func IsExpired(result models.CheckResult) bool {
	return result.Error == nil && result.NotAfter.Before(time.Now())
}

// DaysRemaining returns the number of days until expiry (negative if expired).
func DaysRemaining(result models.CheckResult) int {
	return result.DaysUntilExpiry
}

// ResolveIP attempts a DNS lookup for the given hostname.
func ResolveIP(host string) (string, error) {
	ips, err := net.LookupIP(host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("no IP addresses found for %s", host)
	}
	// Prefer IPv4
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip.String(), nil
		}
	}
	return ips[0].String(), nil
}

// NormalizeHostPort normalizes a host:port string, handling common defaults.
// E.g. "example.com" → ("example.com", 443), "example.com:993" → ("example.com", 993).
func NormalizeHostPort(target string) (string, int) {
	port := 443
	if strings.Contains(target, ":") {
		parts := strings.Split(target, ":")
		if len(parts) > 1 {
			fmt.Sscanf(parts[len(parts)-1], "%d", &port)
			host := strings.Join(parts[:len(parts)-1], ":")
			return host, port
		}
	}
	return target, port
}