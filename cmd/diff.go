package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/nicholas-masini/mnmap/internal/diff"
	"github.com/nicholas-masini/mnmap/internal/report"
	"github.com/nicholas-masini/mnmap/internal/store"
)

var diffCmd = &cobra.Command{
	Use:   "diff",
	Short: "Compare two scans and show changes",
	RunE:  runDiff,
}

func init() {
	diffCmd.Flags().String("store", "scans.db", "SQLite database file path")
	diffCmd.Flags().String("from", "previous", "Source scan: scan ID, 'latest', or 'previous'")
	diffCmd.Flags().String("to", "latest", "Target scan: scan ID, 'latest', or 'previous'")
	diffCmd.Flags().String("format", "table", "Output format: table or json")
	rootCmd.AddCommand(diffCmd)
}

func runDiff(cmd *cobra.Command, args []string) error {
	storePath, _ := cmd.Flags().GetString("store")
	fromRef, _ := cmd.Flags().GetString("from")
	toRef, _ := cmd.Flags().GetString("to")
	format, _ := cmd.Flags().GetString("format")

	db, err := store.Open(storePath)
	if err != nil {
		return fmt.Errorf("opening store: %w", err)
	}
	defer db.Close()

	fromID, err := db.ResolveScanRef(fromRef)
	if err != nil {
		return fmt.Errorf("resolving --from %q: %w", fromRef, err)
	}
	toID, err := db.ResolveScanRef(toRef)
	if err != nil {
		return fmt.Errorf("resolving --to %q: %w", toRef, err)
	}

	if fromID == toID {
		return fmt.Errorf("--from and --to resolve to the same scan (%s)", fromID)
	}

	fromResults, err := db.GetScanResults(fromID)
	if err != nil {
		return fmt.Errorf("loading results for scan %s: %w", fromID, err)
	}
	toResults, err := db.GetScanResults(toID)
	if err != nil {
		return fmt.Errorf("loading results for scan %s: %w", toID, err)
	}

	d := diff.Compare(fromID, toID, fromResults, toResults)

	switch format {
	case "json":
		return report.PrintDiffJSON(os.Stdout, d)
	default:
		report.PrintDiffTable(os.Stdout, d)
	}

	return nil
}

// RunDiffBetween is used by the watch command.
func RunDiffBetween(storePath, fromRef, toRef string) (*diff.Result, error) {
	db, err := store.Open(storePath)
	if err != nil {
		return nil, fmt.Errorf("opening store: %w", err)
	}
	defer db.Close()

	fromID, err := db.ResolveScanRef(fromRef)
	if err != nil {
		return nil, err
	}
	toID, err := db.ResolveScanRef(toRef)
	if err != nil {
		return nil, err
	}

	if fromID == toID {
		return nil, nil
	}

	fromResults, err := db.GetScanResults(fromID)
	if err != nil {
		return nil, err
	}
	toResults, err := db.GetScanResults(toID)
	if err != nil {
		return nil, err
	}

	return diff.Compare(fromID, toID, fromResults, toResults), nil
}
