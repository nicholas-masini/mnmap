package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/spf13/cobra"

	"github.com/nicholas-masini/mnmap/internal/alert"
	"github.com/nicholas-masini/mnmap/internal/report"
	"github.com/nicholas-masini/mnmap/internal/scan"
)

var watchCmd = &cobra.Command{
	Use:   "watch",
	Short: "Repeatedly scan, diff, report, and optionally alert on changes",
	RunE:  runWatch,
}

func init() {
	watchCmd.Flags().StringSlice("target", nil, "Target host, IP, or CIDR (repeatable)")
	watchCmd.Flags().String("targets", "", "File containing targets (one per line)")
	watchCmd.Flags().String("ports", "top100", "Port spec")
	watchCmd.Flags().Int("concurrency", 200, "Max concurrent connections")
	watchCmd.Flags().Int("rate", 0, "Rate limit (tokens/sec); 0 = unlimited")
	watchCmd.Flags().Duration("timeout", 800*time.Millisecond, "Per-connection timeout")
	watchCmd.Flags().Int("retries", 0, "Number of retries (0-2)")
	watchCmd.Flags().String("store", "scans.db", "SQLite database file path")
	watchCmd.Flags().String("tag", "", "Optional tag for scans")
	watchCmd.Flags().Bool("probe", false, "Enable minimal service probes")
	watchCmd.Flags().Duration("every", 10*time.Minute, "Interval between scans")
	watchCmd.Flags().String("webhook", "", "Webhook URL to POST changes to")
	rootCmd.AddCommand(watchCmd)
}

func runWatch(cmd *cobra.Command, args []string) error {
	targetFlags, _ := cmd.Flags().GetStringSlice("target")
	targetsFile, _ := cmd.Flags().GetString("targets")
	portsSpec, _ := cmd.Flags().GetString("ports")
	concurrency, _ := cmd.Flags().GetInt("concurrency")
	rate, _ := cmd.Flags().GetInt("rate")
	timeout, _ := cmd.Flags().GetDuration("timeout")
	retries, _ := cmd.Flags().GetInt("retries")
	storePath, _ := cmd.Flags().GetString("store")
	tag, _ := cmd.Flags().GetString("tag")
	probeEnabled, _ := cmd.Flags().GetBool("probe")
	every, _ := cmd.Flags().GetDuration("every")
	webhookURL, _ := cmd.Flags().GetString("webhook")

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

	if retries < 0 || retries > 2 {
		return fmt.Errorf("retries must be 0-2, got %d", retries)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)

	fmt.Fprintf(os.Stderr, "mnmap watch: scanning every %s (Ctrl+C to stop)\n", every)

	iteration := 0
	for {
		iteration++
		fmt.Fprintf(os.Stderr, "\n── Watch iteration %d (%s) ──\n", iteration, time.Now().Format("15:04:05"))

		// 1. Scan
		scanID, err := RunScanAndGetID(rawTargets, portsSpec, concurrency, rate, timeout, retries, storePath, tag, probeEnabled)
		if err != nil {
			fmt.Fprintf(os.Stderr, "mnmap watch: scan error: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "mnmap watch: scan %s complete\n", scanID)

			// 2. Diff with previous
			d, err := RunDiffBetween(storePath, "previous", "latest")
			if err != nil {
				fmt.Fprintf(os.Stderr, "mnmap watch: diff error: %v\n", err)
			} else if d != nil {
				// 3. Report
				report.PrintDiffTable(os.Stdout, d)

				// 4. Alert
				if webhookURL != "" && d.HasChanges() {
					fmt.Fprintf(os.Stderr, "mnmap watch: sending webhook...\n")
					if err := alert.SendWebhook(webhookURL, scanID, d); err != nil {
						fmt.Fprintf(os.Stderr, "mnmap watch: webhook error: %v\n", err)
					} else {
						fmt.Fprintf(os.Stderr, "mnmap watch: webhook sent successfully\n")
					}
				}
			} else {
				fmt.Fprintf(os.Stderr, "mnmap watch: first scan, no diff available yet\n")
			}
		}

		// Wait for next interval or interrupt.
		select {
		case <-sigCh:
			fmt.Fprintf(os.Stderr, "\nmnmap watch: stopped\n")
			return nil
		case <-time.After(every):
		}
	}
}
