package diff

import (
	"testing"

	"github.com/nicholas-masini/mnmap/internal/store"
)

func TestCompare_NoChanges(t *testing.T) {
	results := []store.PortResult{
		{IP: "1.2.3.4", Port: 80, Proto: "tcp", State: "open"},
		{IP: "1.2.3.4", Port: 443, Proto: "tcp", State: "open"},
	}
	d := Compare("scan1", "scan2", results, results)
	if d.HasChanges() {
		t.Errorf("expected no changes, got %d", len(d.Changes))
	}
}

func TestCompare_NewlyOpened(t *testing.T) {
	old := []store.PortResult{
		{IP: "1.2.3.4", Port: 80, Proto: "tcp", State: "open"},
	}
	new := []store.PortResult{
		{IP: "1.2.3.4", Port: 80, Proto: "tcp", State: "open"},
		{IP: "1.2.3.4", Port: 443, Proto: "tcp", State: "open"},
	}
	d := Compare("scan1", "scan2", old, new)
	if d.Summary.Opened != 1 {
		t.Errorf("expected 1 opened, got %d", d.Summary.Opened)
	}
	if d.Changes[0].Port != 443 {
		t.Errorf("expected port 443, got %d", d.Changes[0].Port)
	}
}

func TestCompare_Closed(t *testing.T) {
	old := []store.PortResult{
		{IP: "1.2.3.4", Port: 80, Proto: "tcp", State: "open"},
		{IP: "1.2.3.4", Port: 443, Proto: "tcp", State: "open"},
	}
	new := []store.PortResult{
		{IP: "1.2.3.4", Port: 80, Proto: "tcp", State: "open"},
	}
	d := Compare("scan1", "scan2", old, new)
	if d.Summary.Closed != 1 {
		t.Errorf("expected 1 closed, got %d", d.Summary.Closed)
	}
}

func TestCompare_FingerprintChanged(t *testing.T) {
	old := []store.PortResult{
		{IP: "1.2.3.4", Port: 443, Proto: "tcp", State: "open",
			Fingerprints: []store.Fingerprint{{Kind: "tls", DataJSON: `{"cn":"old.example.com"}`}}},
	}
	new := []store.PortResult{
		{IP: "1.2.3.4", Port: 443, Proto: "tcp", State: "open",
			Fingerprints: []store.Fingerprint{{Kind: "tls", DataJSON: `{"cn":"new.example.com"}`}}},
	}
	d := Compare("scan1", "scan2", old, new)
	if d.Summary.Changed != 1 {
		t.Errorf("expected 1 changed, got %d", d.Summary.Changed)
	}
}

func TestCompare_ClosedToOpen(t *testing.T) {
	old := []store.PortResult{
		{IP: "1.2.3.4", Port: 80, Proto: "tcp", State: "closed"},
	}
	new := []store.PortResult{
		{IP: "1.2.3.4", Port: 80, Proto: "tcp", State: "open"},
	}
	d := Compare("scan1", "scan2", old, new)
	if d.Summary.Opened != 1 {
		t.Errorf("expected 1 opened, got %d", d.Summary.Opened)
	}
}

func TestCompare_Mixed(t *testing.T) {
	old := []store.PortResult{
		{IP: "10.0.0.1", Port: 22, Proto: "tcp", State: "open"},
		{IP: "10.0.0.1", Port: 80, Proto: "tcp", State: "open"},
		{IP: "10.0.0.2", Port: 443, Proto: "tcp", State: "open"},
	}
	new := []store.PortResult{
		{IP: "10.0.0.1", Port: 22, Proto: "tcp", State: "open"},
		{IP: "10.0.0.1", Port: 3000, Proto: "tcp", State: "open"},
		{IP: "10.0.0.2", Port: 443, Proto: "tcp", State: "closed"},
	}
	d := Compare("scan1", "scan2", old, new)
	if d.Summary.Opened != 1 {
		t.Errorf("expected 1 opened, got %d", d.Summary.Opened)
	}
	if d.Summary.Closed != 2 {
		t.Errorf("expected 2 closed, got %d", d.Summary.Closed)
	}
}
