package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

// DB wraps the SQLite database.
type DB struct {
	db *sql.DB
}

// Open opens (or creates) the SQLite database and initializes the schema.
func Open(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	// Enable WAL mode for better concurrent performance.
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("setting WAL mode: %w", err)
	}

	s := &DB{db: db}
	if err := s.initSchema(); err != nil {
		db.Close()
		return nil, fmt.Errorf("initializing schema: %w", err)
	}
	return s, nil
}

// Close closes the database.
func (s *DB) Close() error {
	return s.db.Close()
}

func (s *DB) initSchema() error {
	var count int
	err := s.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_version'").Scan(&count)
	if err != nil {
		return err
	}

	if count == 0 {
		// Fresh DB — create everything.
		if _, err := s.db.Exec(schemaSQL); err != nil {
			return fmt.Errorf("creating schema: %w", err)
		}
		if _, err := s.db.Exec("INSERT INTO schema_version (version) VALUES (?)", schemaVersion); err != nil {
			return fmt.Errorf("inserting schema version: %w", err)
		}
		return nil
	}

	// Check version.
	var ver int
	if err := s.db.QueryRow("SELECT version FROM schema_version LIMIT 1").Scan(&ver); err != nil {
		return fmt.Errorf("reading schema version: %w", err)
	}
	if ver != schemaVersion {
		return fmt.Errorf("unsupported schema version %d (expected %d)", ver, schemaVersion)
	}
	return nil
}

// InsertScan creates a new scan record.
func (s *DB) InsertScan(scan *Scan) error {
	_, err := s.db.Exec(
		`INSERT INTO scans (id, started_at, finished_at, config_json, config_hash, targets_source, tag)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		scan.ID,
		scan.StartedAt.UTC().Format(time.RFC3339Nano),
		scan.FinishedAt.UTC().Format(time.RFC3339Nano),
		scan.ConfigJSON,
		scan.ConfigHash,
		scan.TargetsSource,
		nullStr(scan.Tag),
	)
	return err
}

// UpdateScanFinished updates the finished_at timestamp.
func (s *DB) UpdateScanFinished(scanID string, finishedAt time.Time) error {
	_, err := s.db.Exec(
		`UPDATE scans SET finished_at = ? WHERE id = ?`,
		finishedAt.UTC().Format(time.RFC3339Nano),
		scanID,
	)
	return err
}

// InsertHost inserts a host record and returns its ID.
func (s *DB) InsertHost(host *Host) (int64, error) {
	res, err := s.db.Exec(
		`INSERT INTO hosts (scan_id, target, ip, hostname) VALUES (?, ?, ?, ?)`,
		host.ScanID, host.Target, host.IP, nullStr(host.Hostname),
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// InsertPort inserts a port record and returns its ID.
func (s *DB) InsertPort(port *Port) (int64, error) {
	res, err := s.db.Exec(
		`INSERT INTO ports (scan_id, host_id, port, proto, state, latency_ms, reason)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		port.ScanID, port.HostID, port.Port, port.Proto, port.State,
		port.LatencyMs, nullStr(port.Reason),
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// InsertFingerprint inserts a fingerprint record.
func (s *DB) InsertFingerprint(fp *Fingerprint) error {
	_, err := s.db.Exec(
		`INSERT INTO fingerprints (scan_id, port_id, kind, data_json)
		 VALUES (?, ?, ?, ?)`,
		fp.ScanID, fp.PortID, fp.Kind, fp.DataJSON,
	)
	return err
}

// BatchInsertResults inserts hosts, ports, and fingerprints in a single transaction.
type PortEntry struct {
	Port      int
	Proto     string
	State     string
	LatencyMs *int64
	Reason    string
	Probes    []Fingerprint
}

type HostEntry struct {
	Target   string
	IP       string
	Hostname string
	Ports    []PortEntry
}

func (s *DB) BatchInsertResults(scanID string, hosts []HostEntry) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	hostStmt, err := tx.Prepare(`INSERT INTO hosts (scan_id, target, ip, hostname) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer hostStmt.Close()

	portStmt, err := tx.Prepare(`INSERT INTO ports (scan_id, host_id, port, proto, state, latency_ms, reason) VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer portStmt.Close()

	fpStmt, err := tx.Prepare(`INSERT INTO fingerprints (scan_id, port_id, kind, data_json) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer fpStmt.Close()

	for _, h := range hosts {
		res, err := hostStmt.Exec(scanID, h.Target, h.IP, nullStr(h.Hostname))
		if err != nil {
			return fmt.Errorf("inserting host %s: %w", h.IP, err)
		}
		hostID, _ := res.LastInsertId()

		for _, p := range h.Ports {
			pres, err := portStmt.Exec(scanID, hostID, p.Port, p.Proto, p.State, p.LatencyMs, nullStr(p.Reason))
			if err != nil {
				return fmt.Errorf("inserting port %s:%d: %w", h.IP, p.Port, err)
			}
			portID, _ := pres.LastInsertId()

			for _, fp := range p.Probes {
				if _, err := fpStmt.Exec(scanID, portID, fp.Kind, fp.DataJSON); err != nil {
					return fmt.Errorf("inserting fingerprint for %s:%d: %w", h.IP, p.Port, err)
				}
			}
			_ = portID
		}
	}

	return tx.Commit()
}

// ResolveScanRef resolves "latest", "previous", or a scan ID.
func (s *DB) ResolveScanRef(ref string) (string, error) {
	switch ref {
	case "latest":
		var id string
		err := s.db.QueryRow(`SELECT id FROM scans ORDER BY started_at DESC LIMIT 1`).Scan(&id)
		if err == sql.ErrNoRows {
			return "", fmt.Errorf("no scans found")
		}
		return id, err
	case "previous":
		var id string
		err := s.db.QueryRow(`SELECT id FROM scans ORDER BY started_at DESC LIMIT 1 OFFSET 1`).Scan(&id)
		if err == sql.ErrNoRows {
			return "", fmt.Errorf("no previous scan found (need at least 2 scans)")
		}
		return id, err
	default:
		var id string
		err := s.db.QueryRow(`SELECT id FROM scans WHERE id = ?`, ref).Scan(&id)
		if err == sql.ErrNoRows {
			return "", fmt.Errorf("scan %q not found", ref)
		}
		return id, err
	}
}

// GetScan retrieves a scan by ID.
func (s *DB) GetScan(id string) (*Scan, error) {
	scan := &Scan{}
	var startedAt, finishedAt string
	var tag sql.NullString
	err := s.db.QueryRow(
		`SELECT id, started_at, finished_at, config_json, config_hash, targets_source, tag FROM scans WHERE id = ?`, id,
	).Scan(&scan.ID, &startedAt, &finishedAt, &scan.ConfigJSON, &scan.ConfigHash, &scan.TargetsSource, &tag)
	if err != nil {
		return nil, err
	}
	scan.StartedAt, _ = time.Parse(time.RFC3339Nano, startedAt)
	scan.FinishedAt, _ = time.Parse(time.RFC3339Nano, finishedAt)
	if tag.Valid {
		scan.Tag = tag.String
	}
	return scan, nil
}

// GetScanResults retrieves all port results for a scan.
func (s *DB) GetScanResults(scanID string) ([]PortResult, error) {
	rows, err := s.db.Query(`
		SELECT h.ip, h.hostname, p.port, p.proto, p.state, p.latency_ms, p.id
		FROM ports p
		JOIN hosts h ON h.id = p.host_id
		WHERE p.scan_id = ?
		ORDER BY h.ip, p.port
	`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []PortResult
	for rows.Next() {
		var r PortResult
		var hostname sql.NullString
		var latency sql.NullInt64
		var portID int64
		if err := rows.Scan(&r.IP, &hostname, &r.Port, &r.Proto, &r.State, &latency, &portID); err != nil {
			return nil, err
		}
		if hostname.Valid {
			r.Hostname = hostname.String
		}
		if latency.Valid {
			r.LatencyMs = &latency.Int64
		}

		// Load fingerprints for this port.
		fps, err := s.getFingerprints(portID)
		if err != nil {
			return nil, err
		}
		r.Fingerprints = fps
		results = append(results, r)
	}
	return results, rows.Err()
}

func (s *DB) getFingerprints(portID int64) ([]Fingerprint, error) {
	rows, err := s.db.Query(`SELECT id, scan_id, port_id, kind, data_json FROM fingerprints WHERE port_id = ?`, portID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var fps []Fingerprint
	for rows.Next() {
		var fp Fingerprint
		if err := rows.Scan(&fp.ID, &fp.ScanID, &fp.PortID, &fp.Kind, &fp.DataJSON); err != nil {
			return nil, err
		}
		fps = append(fps, fp)
	}
	return fps, rows.Err()
}

// ListScans returns all scans ordered by start time descending.
func (s *DB) ListScans(limit int) ([]Scan, error) {
	rows, err := s.db.Query(`SELECT id, started_at, finished_at, config_json, config_hash, targets_source, tag FROM scans ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var scans []Scan
	for rows.Next() {
		var sc Scan
		var startedAt, finishedAt string
		var tag sql.NullString
		if err := rows.Scan(&sc.ID, &startedAt, &finishedAt, &sc.ConfigJSON, &sc.ConfigHash, &sc.TargetsSource, &tag); err != nil {
			return nil, err
		}
		sc.StartedAt, _ = time.Parse(time.RFC3339Nano, startedAt)
		sc.FinishedAt, _ = time.Parse(time.RFC3339Nano, finishedAt)
		if tag.Valid {
			sc.Tag = tag.String
		}
		scans = append(scans, sc)
	}
	return scans, rows.Err()
}

// ScanStats returns summary statistics for a scan.
type ScanStats struct {
	TotalHosts int
	TotalPorts int
	OpenPorts  int
	ClosedPorts int
	TimeoutPorts int
}

func (s *DB) GetScanStats(scanID string) (*ScanStats, error) {
	stats := &ScanStats{}
	err := s.db.QueryRow(`SELECT COUNT(DISTINCT h.id) FROM hosts h WHERE h.scan_id = ?`, scanID).Scan(&stats.TotalHosts)
	if err != nil {
		return nil, err
	}
	err = s.db.QueryRow(`SELECT COUNT(*) FROM ports WHERE scan_id = ?`, scanID).Scan(&stats.TotalPorts)
	if err != nil {
		return nil, err
	}
	err = s.db.QueryRow(`SELECT COUNT(*) FROM ports WHERE scan_id = ? AND state = 'open'`, scanID).Scan(&stats.OpenPorts)
	if err != nil {
		return nil, err
	}
	err = s.db.QueryRow(`SELECT COUNT(*) FROM ports WHERE scan_id = ? AND state = 'closed'`, scanID).Scan(&stats.ClosedPorts)
	if err != nil {
		return nil, err
	}
	err = s.db.QueryRow(`SELECT COUNT(*) FROM ports WHERE scan_id = ? AND state = 'timeout'`, scanID).Scan(&stats.TimeoutPorts)
	if err != nil {
		return nil, err
	}
	return stats, nil
}

func nullStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// ConfigToJSON serializes a scan config to JSON.
func ConfigToJSON(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}
