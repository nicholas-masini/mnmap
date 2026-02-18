package cmd

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/nicholas-masini/mnmap/internal/scan"
	"github.com/nicholas-masini/mnmap/internal/store"
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Run a TCP connect scan against targets",
	RunE:  runScan,
}

func init() {
	scanCmd.Flags().StringSlice("target", nil, "Target host, IP, or CIDR (repeatable)")
	scanCmd.Flags().String("targets", "", "File containing targets (one per line)")
	scanCmd.Flags().String("ports", "top100", "Port spec: e.g. 22,80,443,3000-3010 or top100/top1000")
	scanCmd.Flags().Int("concurrency", 200, "Max concurrent connections")
	scanCmd.Flags().Int("rate", 0, "Rate limit (tokens/sec); 0 = unlimited")
	scanCmd.Flags().Duration("timeout", 800*time.Millisecond, "Per-connection timeout")
	scanCmd.Flags().Int("retries", 0, "Number of retries (0-2)")
	scanCmd.Flags().String("store", "scans.db", "SQLite database file path")
	scanCmd.Flags().String("tag", "", "Optional tag for this scan")
	scanCmd.Flags().Bool("probe", false, "Enable minimal service probes")
	rootCmd.AddCommand(scanCmd)
}

func runScan(cmd *cobra.Command, args []string) error {
	// Collect targets.
	targetFlags, _ := cmd.Flags().GetStringSlice("target")
	targetsFile, _ := cmd.Flags().GetString("targets")

	var rawTargets []string
	rawTargets = append(rawTargets, targetFlags...)

	if targetsFile != "" {
		fileTargets, err := scan.LoadTargetsFile(targetsFile)
		if err != nil {
			return err
		}
		rawTargets = append(rawTargets, fileTargets...)
	}

	if len(rawTargets) == 0 {
		return fmt.Errorf("no targets specified; use --target or --targets")
	}

	// Parse ports.
	portsSpec, _ := cmd.Flags().GetString("ports")
	ports, err := scan.ParsePorts(portsSpec)
	if err != nil {
		return fmt.Errorf("parsing ports: %w", err)
	}

	// Parse other flags.
	concurrency, _ := cmd.Flags().GetInt("concurrency")
	rate, _ := cmd.Flags().GetInt("rate")
	timeout, _ := cmd.Flags().GetDuration("timeout")
	retries, _ := cmd.Flags().GetInt("retries")
	storePath, _ := cmd.Flags().GetString("store")
	tag, _ := cmd.Flags().GetString("tag")
	probeEnabled, _ := cmd.Flags().GetBool("probe")

	if retries < 0 || retries > 2 {
		return fmt.Errorf("retries must be 0-2, got %d", retries)
	}

	// Expand targets.
	targets, err := scan.ExpandTargets(rawTargets)
	if err != nil {
		return fmt.Errorf("expanding targets: %w", err)
	}

	fmt.Fprintf(os.Stderr, "mnmap: scanning %d host(s), %d port(s), concurrency=%d\n",
		len(targets), len(ports), concurrency)

	// Open database.
	db, err := store.Open(storePath)
	if err != nil {
		return fmt.Errorf("opening store: %w", err)
	}
	defer db.Close()

	// Build scan config.
	cfg := scan.Config{
		Ports:        ports,
		Concurrency:  concurrency,
		Rate:         rate,
		Timeout:      timeout,
		Retries:      retries,
		ProbeEnabled: probeEnabled,
	}

	scanID := uuid.New().String()
	startedAt := time.Now().UTC()

	configJSON := store.ConfigToJSON(map[string]interface{}{
		"ports":       portsSpec,
		"concurrency": concurrency,
		"rate":        rate,
		"timeout":     timeout.String(),
		"retries":     retries,
		"probe":       probeEnabled,
	})
	configHash := fmt.Sprintf("%x", sha256.Sum256([]byte(configJSON)))

	// Insert scan record.
	scanRec := &store.Scan{
		ID:            scanID,
		StartedAt:     startedAt,
		FinishedAt:    startedAt, // will update after
		ConfigJSON:    configJSON,
		ConfigHash:    configHash,
		TargetsSource: strings.Join(rawTargets, ","),
		Tag:           tag,
	}
	if err := db.InsertScan(scanRec); err != nil {
		return fmt.Errorf("inserting scan record: %w", err)
	}

	// Run scan with context for cancellation.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	go func() {
		<-sigCh
		fmt.Fprintf(os.Stderr, "\nmnmap: interrupted, finishing...\n")
		cancel()
	}()

	results, err := scan.Run(ctx, targets, cfg)
	if err != nil && ctx.Err() == nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	finishedAt := time.Now().UTC()
	if err := db.UpdateScanFinished(scanID, finishedAt); err != nil {
		return fmt.Errorf("updating scan: %w", err)
	}

	// Group results by host for batch insert.
	hostMap := make(map[string]*store.HostEntry)
	var hostOrder []string
	for _, r := range results {
		key := r.Target.IP
		he, ok := hostMap[key]
		if !ok {
			he = &store.HostEntry{
				Target:   r.Target.Original,
				IP:       r.Target.IP,
				Hostname: r.Target.Hostname,
			}
			hostMap[key] = he
			hostOrder = append(hostOrder, key)
		}
		pe := store.PortEntry{
			Port:      r.Port,
			Proto:     "tcp",
			State:     r.State,
			LatencyMs: r.LatencyMs,
			Reason:    r.Reason,
		}
		for _, fp := range r.Probes {
			pe.Probes = append(pe.Probes, store.Fingerprint{
				Kind:     fp.Kind,
				DataJSON: fp.DataJSON,
			})
		}
		he.Ports = append(he.Ports, pe)
	}

	hosts := make([]store.HostEntry, 0, len(hostOrder))
	for _, key := range hostOrder {
		hosts = append(hosts, *hostMap[key])
	}

	if err := db.BatchInsertResults(scanID, hosts); err != nil {
		return fmt.Errorf("storing results: %w", err)
	}

	// Summary
	openCount := 0
	for _, r := range results {
		if r.State == "open" {
			openCount++
		}
	}

	elapsed := finishedAt.Sub(startedAt).Round(time.Millisecond)
	fmt.Fprintf(os.Stderr, "mnmap: scan complete in %s — %d open ports found\n", elapsed, openCount)
	fmt.Fprintf(os.Stderr, "mnmap: scan ID: %s\n", scanID)
	fmt.Fprintf(os.Stderr, "mnmap: results stored in %s\n", storePath)

	return nil
}

// RunScanAndGetID is used by the watch command. Returns scan ID.
func RunScanAndGetID(rawTargets []string, portsSpec string, concurrency, rate int,
	timeout time.Duration, retries int, storePath, tag string, probeEnabled bool) (string, error) {

	ports, err := scan.ParsePorts(portsSpec)
	if err != nil {
		return "", fmt.Errorf("parsing ports: %w", err)
	}

	targets, err := scan.ExpandTargets(rawTargets)
	if err != nil {
		return "", fmt.Errorf("expanding targets: %w", err)
	}

	db, err := store.Open(storePath)
	if err != nil {
		return "", fmt.Errorf("opening store: %w", err)
	}
	defer db.Close()

	cfg := scan.Config{
		Ports:        ports,
		Concurrency:  concurrency,
		Rate:         rate,
		Timeout:      timeout,
		Retries:      retries,
		ProbeEnabled: probeEnabled,
	}

	scanID := uuid.New().String()
	startedAt := time.Now().UTC()

	configJSON := store.ConfigToJSON(map[string]interface{}{
		"ports":       portsSpec,
		"concurrency": concurrency,
		"rate":        rate,
		"timeout":     timeout.String(),
		"retries":     retries,
		"probe":       probeEnabled,
	})
	configHash := fmt.Sprintf("%x", sha256.Sum256([]byte(configJSON)))

	scanRec := &store.Scan{
		ID:            scanID,
		StartedAt:     startedAt,
		FinishedAt:    startedAt,
		ConfigJSON:    configJSON,
		ConfigHash:    configHash,
		TargetsSource: strings.Join(rawTargets, ","),
		Tag:           tag,
	}
	if err := db.InsertScan(scanRec); err != nil {
		return "", fmt.Errorf("inserting scan record: %w", err)
	}

	ctx := context.Background()
	results, err := scan.Run(ctx, targets, cfg)
	if err != nil {
		return "", fmt.Errorf("scan failed: %w", err)
	}

	finishedAt := time.Now().UTC()
	if err := db.UpdateScanFinished(scanID, finishedAt); err != nil {
		return "", fmt.Errorf("updating scan: %w", err)
	}

	hostMap := make(map[string]*store.HostEntry)
	var hostOrder []string
	for _, r := range results {
		key := r.Target.IP
		he, ok := hostMap[key]
		if !ok {
			he = &store.HostEntry{
				Target:   r.Target.Original,
				IP:       r.Target.IP,
				Hostname: r.Target.Hostname,
			}
			hostMap[key] = he
			hostOrder = append(hostOrder, key)
		}
		pe := store.PortEntry{
			Port:      r.Port,
			Proto:     "tcp",
			State:     r.State,
			LatencyMs: r.LatencyMs,
			Reason:    r.Reason,
		}
		for _, fp := range r.Probes {
			pe.Probes = append(pe.Probes, store.Fingerprint{
				Kind:     fp.Kind,
				DataJSON: fp.DataJSON,
			})
		}
		he.Ports = append(he.Ports, pe)
	}

	hosts := make([]store.HostEntry, 0, len(hostOrder))
	for _, key := range hostOrder {
		hosts = append(hosts, *hostMap[key])
	}

	if err := db.BatchInsertResults(scanID, hosts); err != nil {
		return "", fmt.Errorf("storing results: %w", err)
	}

	return scanID, nil
}
