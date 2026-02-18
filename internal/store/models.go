package store

import "time"

// Scan represents a scan record.
type Scan struct {
	ID            string
	StartedAt     time.Time
	FinishedAt    time.Time
	ConfigJSON    string
	ConfigHash    string
	TargetsSource string
	Tag           string
}

// Host represents a host discovered in a scan.
type Host struct {
	ID       int64
	ScanID   string
	Target   string // original input
	IP       string
	Hostname string
}

// Port represents a port result for a host.
type Port struct {
	ID        int64
	ScanID    string
	HostID    int64
	Port      int
	Proto     string
	State     string // "open", "closed", "timeout"
	LatencyMs *int64
	Reason    string
}

// Fingerprint stores probe results as JSON.
type Fingerprint struct {
	ID       int64
	ScanID   string
	PortID   int64
	Kind     string // "http", "tls", "ssh", "banner"
	DataJSON string
}

// PortResult is a combined view for reporting and diffing.
type PortResult struct {
	IP            string
	Hostname      string
	Port          int
	Proto         string
	State         string
	LatencyMs     *int64
	Fingerprints  []Fingerprint
}
