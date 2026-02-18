package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/nicholas-masini/mnmap/internal/report"
	"github.com/nicholas-masini/mnmap/internal/store"
)

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Show a report for a scan",
	RunE:  runReport,
}

func init() {
	reportCmd.Flags().String("store", "scans.db", "SQLite database file path")
	reportCmd.Flags().String("scan", "latest", "Scan ID or 'latest'")
	reportCmd.Flags().String("format", "table", "Output format: table or json")
	rootCmd.AddCommand(reportCmd)
}

func runReport(cmd *cobra.Command, args []string) error {
	storePath, _ := cmd.Flags().GetString("store")
	scanRef, _ := cmd.Flags().GetString("scan")
	format, _ := cmd.Flags().GetString("format")

	db, err := store.Open(storePath)
	if err != nil {
		return fmt.Errorf("opening store: %w", err)
	}
	defer db.Close()

	scanID, err := db.ResolveScanRef(scanRef)
	if err != nil {
		return fmt.Errorf("resolving scan %q: %w", scanRef, err)
	}

	scanRec, err := db.GetScan(scanID)
	if err != nil {
		return fmt.Errorf("loading scan: %w", err)
	}

	stats, err := db.GetScanStats(scanID)
	if err != nil {
		return fmt.Errorf("loading stats: %w", err)
	}

	results, err := db.GetScanResults(scanID)
	if err != nil {
		return fmt.Errorf("loading results: %w", err)
	}

	rpt := &report.ScanReport{
		Scan:    scanRec,
		Stats:   stats,
		Results: results,
	}

	switch format {
	case "json":
		return report.PrintJSON(os.Stdout, rpt)
	default:
		report.PrintTable(os.Stdout, rpt)
	}

	return nil
}
