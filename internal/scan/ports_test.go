package scan

import (
	"testing"
)

func TestParsePorts_Individual(t *testing.T) {
	ports, err := ParsePorts("22,80,443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	expected := []int{22, 80, 443}
	if len(ports) != len(expected) {
		t.Fatalf("expected %d ports, got %d", len(expected), len(ports))
	}
	for i, p := range ports {
		if p != expected[i] {
			t.Errorf("port[%d] = %d, want %d", i, p, expected[i])
		}
	}
}

func TestParsePorts_Range(t *testing.T) {
	ports, err := ParsePorts("3000-3005")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	expected := []int{3000, 3001, 3002, 3003, 3004, 3005}
	if len(ports) != len(expected) {
		t.Fatalf("expected %d ports, got %d", len(expected), len(ports))
	}
	for i, p := range ports {
		if p != expected[i] {
			t.Errorf("port[%d] = %d, want %d", i, p, expected[i])
		}
	}
}

func TestParsePorts_Mixed(t *testing.T) {
	ports, err := ParsePorts("22, 80, 3000-3002, 443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	expected := []int{22, 80, 443, 3000, 3001, 3002}
	if len(ports) != len(expected) {
		t.Fatalf("expected %d ports, got %d", len(expected), len(ports))
	}
	for i, p := range ports {
		if p != expected[i] {
			t.Errorf("port[%d] = %d, want %d", i, p, expected[i])
		}
	}
}

func TestParsePorts_Dedup(t *testing.T) {
	ports, err := ParsePorts("80,80,80")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ports) != 1 || ports[0] != 80 {
		t.Fatalf("expected [80], got %v", ports)
	}
}

func TestParsePorts_Presets(t *testing.T) {
	top100, err := ParsePorts("top100")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(top100) != 100 {
		t.Errorf("top100 has %d ports, want 100", len(top100))
	}

	top1000, err := ParsePorts("top1000")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(top1000) < 100 {
		t.Errorf("top1000 has %d ports, want >= 100", len(top1000))
	}
}

func TestParsePorts_Errors(t *testing.T) {
	cases := []string{
		"",
		"abc",
		"0",
		"99999",
		"100-50",
		"-1",
	}
	for _, c := range cases {
		_, err := ParsePorts(c)
		if err == nil {
			t.Errorf("expected error for %q, got nil", c)
		}
	}
}

func TestParsePorts_CaseInsensitivePreset(t *testing.T) {
	ports, err := ParsePorts("Top100")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ports) != 100 {
		t.Errorf("Top100 has %d ports, want 100", len(ports))
	}
}
