package diff

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/nicholas-masini/mnmap/internal/store"
)

// ChangeType describes what changed.
type ChangeType string

const (
	Opened  ChangeType = "opened"
	Closed  ChangeType = "closed"
	Changed ChangeType = "changed"
)

// Change represents a single diff entry.
type Change struct {
	IP       string            `json:"ip"`
	Hostname string            `json:"hostname,omitempty"`
	Port     int               `json:"port"`
	Proto    string            `json:"proto"`
	Type     ChangeType        `json:"type"`
	Details  map[string]string `json:"details,omitempty"`
}

// Summary holds aggregate counts.
type Summary struct {
	Opened  int `json:"opened"`
	Closed  int `json:"closed"`
	Changed int `json:"changed"`
}

// Result is the full diff output.
type Result struct {
	FromScanID string   `json:"from_scan_id"`
	ToScanID   string   `json:"to_scan_id"`
	Summary    Summary  `json:"summary"`
	Changes    []Change `json:"changes"`
}

// portKey is the diff identity.
type portKey struct {
	IP    string
	Proto string
	Port  int
}

type portInfo struct {
	State    string
	Hostname string
	FPHash   string
}

// Compare computes the diff between two sets of scan results.
func Compare(fromID, toID string, fromResults, toResults []store.PortResult) *Result {
	oldMap := buildMap(fromResults)
	newMap := buildMap(toResults)

	var changes []Change

	// Check for opened and changed ports.
	for key, newInfo := range newMap {
		oldInfo, existed := oldMap[key]
		if !existed || oldInfo.State != "open" {
			if newInfo.State == "open" {
				changes = append(changes, Change{
					IP:       key.IP,
					Hostname: newInfo.Hostname,
					Port:     key.Port,
					Proto:    key.Proto,
					Type:     Opened,
					Details:  map[string]string{"state": newInfo.State},
				})
			}
			continue
		}
		// Both open — check fingerprint change.
		if newInfo.State == "open" && newInfo.FPHash != "" && oldInfo.FPHash != "" && newInfo.FPHash != oldInfo.FPHash {
			changes = append(changes, Change{
				IP:       key.IP,
				Hostname: newInfo.Hostname,
				Port:     key.Port,
				Proto:    key.Proto,
				Type:     Changed,
				Details: map[string]string{
					"old_fingerprint_hash": oldInfo.FPHash[:12],
					"new_fingerprint_hash": newInfo.FPHash[:12],
				},
			})
		}
	}

	// Check for closed ports.
	for key, oldInfo := range oldMap {
		if oldInfo.State != "open" {
			continue
		}
		newInfo, exists := newMap[key]
		if !exists || newInfo.State != "open" {
			changes = append(changes, Change{
				IP:       key.IP,
				Hostname: oldInfo.Hostname,
				Port:     key.Port,
				Proto:    key.Proto,
				Type:     Closed,
				Details:  map[string]string{"previous_state": "open"},
			})
		}
	}

	// Sort changes for deterministic output.
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].IP != changes[j].IP {
			return changes[i].IP < changes[j].IP
		}
		if changes[i].Port != changes[j].Port {
			return changes[i].Port < changes[j].Port
		}
		return changes[i].Type < changes[j].Type
	})

	summary := Summary{}
	for _, c := range changes {
		switch c.Type {
		case Opened:
			summary.Opened++
		case Closed:
			summary.Closed++
		case Changed:
			summary.Changed++
		}
	}

	return &Result{
		FromScanID: fromID,
		ToScanID:   toID,
		Summary:    summary,
		Changes:    changes,
	}
}

func buildMap(results []store.PortResult) map[portKey]portInfo {
	m := make(map[portKey]portInfo, len(results))
	for _, r := range results {
		key := portKey{IP: r.IP, Proto: r.Proto, Port: r.Port}
		m[key] = portInfo{
			State:    r.State,
			Hostname: r.Hostname,
			FPHash:   fingerprintHash(r.Fingerprints),
		}
	}
	return m
}

func fingerprintHash(fps []store.Fingerprint) string {
	if len(fps) == 0 {
		return ""
	}
	// Build a canonical representation: sort by kind, then hash.
	type entry struct {
		Kind string `json:"kind"`
		Data string `json:"data"`
	}
	entries := make([]entry, len(fps))
	for i, fp := range fps {
		entries[i] = entry{Kind: fp.Kind, Data: fp.DataJSON}
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Kind < entries[j].Kind
	})
	b, _ := json.Marshal(entries)
	h := sha256.Sum256(b)
	return fmt.Sprintf("%x", h[:])
}

// HasChanges returns true if the diff contains any changes.
func (r *Result) HasChanges() bool {
	return len(r.Changes) > 0
}
