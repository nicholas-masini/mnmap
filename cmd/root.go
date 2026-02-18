package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "mnmap",
	Short: "mnmap — TCP port scanner with inventory, diff & alerts",
	Long: `mnmap is an MVP CLI tool that performs TCP connect scans,
stores results in SQLite, detects changes between scans, and
optionally sends webhook alerts on changes.`,
}

// Execute runs the root command.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
