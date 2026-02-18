package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/nicholas-masini/mnmap/internal/diff"
	"github.com/nicholas-masini/mnmap/internal/store"
)

// ScanReport holds data for rendering a scan report.
type ScanReport struct {
	Scan    *store.Scan        `json:"scan"`
	Stats   *store.ScanStats   `json:"stats"`
	Results []store.PortResult `json:"results"`
}

// PrintTable writes a human-readable table report.
func PrintTable(w io.Writer, rpt *ScanReport) {
	fmt.Fprintf(w, "\n── Scan Report ──────────────────────────────────\n")
	fmt.Fprintf(w, "  Scan ID:    %s\n", rpt.Scan.ID)
	fmt.Fprintf(w, "  Started:    %s\n", rpt.Scan.StartedAt.Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(w, "  Finished:   %s\n", rpt.Scan.FinishedAt.Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(w, "  Duration:   %s\n", rpt.Scan.FinishedAt.Sub(rpt.Scan.StartedAt).Round(1e6))
	if rpt.Scan.Tag != "" {
		fmt.Fprintf(w, "  Tag:        %s\n", rpt.Scan.Tag)
	}
	fmt.Fprintf(w, "  Hosts:      %d\n", rpt.Stats.TotalHosts)
	fmt.Fprintf(w, "  Ports:      %d total, %d open, %d closed, %d timeout\n",
		rpt.Stats.TotalPorts, rpt.Stats.OpenPorts, rpt.Stats.ClosedPorts, rpt.Stats.TimeoutPorts)
	fmt.Fprintf(w, "─────────────────────────────────────────────────\n\n")

	// Group open ports by host.
	hostPorts := make(map[string][]store.PortResult)
	var hostOrder []string
	for _, r := range rpt.Results {
		if r.State != "open" {
			continue
		}
		if _, ok := hostPorts[r.IP]; !ok {
			hostOrder = append(hostOrder, r.IP)
		}
		hostPorts[r.IP] = append(hostPorts[r.IP], r)
	}

	if len(hostPorts) == 0 {
		fmt.Fprintf(w, "  No open ports found.\n\n")
		return
	}

	for _, ip := range hostOrder {
		ports := hostPorts[ip]
		hostname := ports[0].Hostname
		if hostname != "" {
			fmt.Fprintf(w, "  Host: %s (%s)\n", ip, hostname)
		} else {
			fmt.Fprintf(w, "  Host: %s\n", ip)
		}

		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintf(tw, "    PORT\tSTATE\tLATENCY\tINFO\n")
		for _, p := range ports {
			latStr := "-"
			if p.LatencyMs != nil {
				latStr = fmt.Sprintf("%dms", *p.LatencyMs)
			}
			info := formatFingerprints(p.Fingerprints)
			fmt.Fprintf(tw, "    %d/%s\t%s\t%s\t%s\n", p.Port, p.Proto, p.State, latStr, info)
		}
		tw.Flush()
		fmt.Fprintln(w)
	}
}

// PrintJSON writes the report as JSON.
func PrintJSON(w io.Writer, rpt *ScanReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rpt)
}

// PrintDiffTable writes a human-readable diff report.
func PrintDiffTable(w io.Writer, d *diff.Result) {
	fmt.Fprintf(w, "\n── Diff Report ─────────────────────────────────\n")
	fmt.Fprintf(w, "  From: %s\n", d.FromScanID)
	fmt.Fprintf(w, "  To:   %s\n", d.ToScanID)
	fmt.Fprintf(w, "  Summary: %d opened, %d closed, %d changed\n",
		d.Summary.Opened, d.Summary.Closed, d.Summary.Changed)
	fmt.Fprintf(w, "─────────────────────────────────────────────────\n\n")

	if len(d.Changes) == 0 {
		fmt.Fprintf(w, "  No changes detected.\n\n")
		return
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "  IP\tPORT\tCHANGE\tDETAILS\n")
	for _, c := range d.Changes {
		details := formatDetails(c.Details)
		fmt.Fprintf(tw, "  %s\t%d/%s\t%s\t%s\n", c.IP, c.Port, c.Proto, c.Type, details)
	}
	tw.Flush()
	fmt.Fprintln(w)
}

// PrintDiffJSON writes the diff as JSON.
func PrintDiffJSON(w io.Writer, d *diff.Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

func formatFingerprints(fps []store.Fingerprint) string {
	if len(fps) == 0 {
		return ""
	}
	var parts []string
	for _, fp := range fps {
		var data map[string]interface{}
		json.Unmarshal([]byte(fp.DataJSON), &data)
		switch fp.Kind {
		case "tls":
			cn, _ := data["cn"].(string)
			parts = append(parts, fmt.Sprintf("TLS: %s", cn))
		case "http":
			code, _ := data["status_code"].(float64)
			server, _ := data["server"].(string)
			parts = append(parts, fmt.Sprintf("HTTP %d %s", int(code), server))
		case "ssh":
			banner, _ := data["banner"].(string)
			parts = append(parts, fmt.Sprintf("SSH: %s", banner))
		default:
			parts = append(parts, fmt.Sprintf("%s: %s", fp.Kind, fp.DataJSON))
		}
	}
	return strings.Join(parts, "; ")
}

func formatDetails(d map[string]string) string {
	if len(d) == 0 {
		return ""
	}
	var parts []string
	for k, v := range d {
		parts = append(parts, fmt.Sprintf("%s=%s", k, v))
	}
	return strings.Join(parts, ", ")
}
