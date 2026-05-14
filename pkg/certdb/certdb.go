// Copyright © 2026 cert-watcher Authors
// SPDX-License-Identifier: MIT

// Package certdb provides SQLite-based persistence for certificate check results,
// enabling historical tracking and trend analysis over time.
package certdb

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"cert-watcher/pkg/models"

	_ "github.com/mattn/go-sqlite3"
)

// DB wraps an SQLite database connection and provides certificate result storage.
type DB struct {
	db *sql.DB
}

// Open opens (or creates) an SQLite database at the given path.
// It automatically runs schema migrations on first open.
func Open(path string) (*DB, error) {
	// Ensure parent directory exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}

	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// Configure connection pool
	db.SetMaxOpenConns(1) // SQLite is serial; parallel connections cause locking
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(time.Hour)

	d := &DB{db: db}
	if err := d.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}

	return d, nil
}

// migrate creates the necessary tables if they don't exist.
func (d *DB) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS check_results (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		host          TEXT NOT NULL,
		port          INTEGER NOT NULL,
		subject       TEXT,
		issuer        TEXT,
		not_before    TEXT,
		not_after     TEXT,
		days_until_expiry INTEGER,
		health_score  INTEGER,
		status        TEXT,
		error_msg     TEXT,
		checked_at    TEXT NOT NULL
	);

	CREATE INDEX IF NOT EXISTS idx_check_results_host ON check_results(host);
	CREATE INDEX IF NOT EXISTS idx_check_results_checked_at ON check_results(checked_at);
	CREATE INDEX IF NOT EXISTS idx_check_results_not_after ON check_results(not_after);
	`
	_, err := d.db.Exec(schema)
	return err
}

// Insert stores a check result in the database.
func (d *DB) Insert(r models.CheckResult) error {
	checkedAt := r.CheckedAt.Format(time.RFC3339)
	notBefore := ""
	notAfter := ""
	if !r.NotBefore.IsZero() {
		notBefore = r.NotBefore.Format(time.RFC3339)
	}
	if !r.NotAfter.IsZero() {
		notAfter = r.NotAfter.Format(time.RFC3339)
	}

	errMsg := ""
	if r.Error != nil {
		errMsg = r.Error.Error()
	}

	query := `
	INSERT INTO check_results
		(host, port, subject, issuer, not_before, not_after,
		 days_until_expiry, health_score, status, error_msg, checked_at)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	_, err := d.db.Exec(query,
		r.Host, r.Port, r.Subject, r.Issuer,
		notBefore, notAfter,
		r.DaysUntilExpiry, r.HealthScore(),
		r.Status(), errMsg, checkedAt,
	)
	if err != nil {
		return fmt.Errorf("insert: %w", err)
	}
	return nil
}

// Query returns all stored check results, optionally filtered by host.
func (d *DB) Query(host string, limit int) ([]models.CheckResult, error) {
	query := `
	SELECT host, port, subject, issuer, not_before, not_after,
	       days_until_expiry, health_score, status, error_msg, checked_at
	FROM check_results
	`
	var rows *sql.Rows
	var err error

	if host != "" {
		query += " WHERE host = ? ORDER BY checked_at DESC"
		if limit > 0 {
			query += fmt.Sprintf(" LIMIT %d", limit)
		}
		rows, err = d.db.Query(query, host)
	} else {
		if limit > 0 {
			query += fmt.Sprintf(" ORDER BY checked_at DESC LIMIT %d", limit)
		}
		rows, err = d.db.Query(query)
	}
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	defer rows.Close()

	var results []models.CheckResult
	for rows.Next() {
		var r models.CheckResult
		var notBefore, notAfter, checkedAt string
		var errMsg sql.NullString

		err := rows.Scan(
			&r.Host, &r.Port, &r.Subject, &r.Issuer,
			&notBefore, &notAfter,
			&r.DaysUntilExpiry,
			// health_score is computed, scan a placeholder
			// status
			&errMsg, &checkedAt,
		)
		if err != nil {
			continue
		}

		if notBefore != "" {
			r.NotBefore, _ = time.Parse(time.RFC3339, notBefore)
		}
		if notAfter != "" {
			r.NotAfter, _ = time.Parse(time.RFC3339, notAfter)
		}
		r.CheckedAt, _ = time.Parse(time.RFC3339, checkedAt)
		if errMsg.Valid {
			r.Error = fmt.Errorf("%s", errMsg.String)
		}

		results = append(results, r)
	}

	return results, nil
}

// Latest returns the most recent check result for each distinct host.
func (d *DB) Latest() ([]models.CheckResult, error) {
	query := `
	SELECT DISTINCT host FROM check_results ORDER BY host
	`
	rows, err := d.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []models.CheckResult
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			continue
		}
		latest, err := d.Query(host, 1)
		if err == nil && len(latest) > 0 {
			results = append(results, latest[0])
		}
	}
	return results, nil
}

// DeleteBefore removes all results older than the given time.
func (d *DB) DeleteBefore(t time.Time) (int64, error) {
	res, err := d.db.Exec("DELETE FROM check_results WHERE checked_at < ?", t.Format(time.RFC3339))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Close releases the database connection.
func (d *DB) Close() error {
	return d.db.Close()
}