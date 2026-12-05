package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/git-vac/riftplan/internal/review"
)

var version = "dev"

const usage = "Usage: riftplan review --plan plan.json --inventory workloads.json [--format markdown|json]"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, stderr io.Writer) int {
	if len(args) == 1 {
		switch args[0] {
		case "--version":
			fmt.Fprintln(out, "riftplan", version)
			return review.ExitClean
		case "--help", "-h":
			fmt.Fprintln(out, usage)
			return review.ExitClean
		}
	}
	if len(args) == 0 || args[0] != "review" {
		fmt.Fprintln(stderr, usage)
		return review.ExitIncomplete
	}
	flags := flag.NewFlagSet("review", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { fmt.Fprintln(stderr, usage) }
	planPath := flags.String("plan", "", "saved Terraform plan JSON")
	inventoryPath := flags.String("inventory", "", "workload inventory JSON")
	format := flags.String("format", "markdown", "markdown or json")
	if err := flags.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return review.ExitClean
		}
		return review.ExitIncomplete
	}
	if flags.NArg() != 0 || *planPath == "" || *inventoryPath == "" || (*format != "markdown" && *format != "json") {
		flags.Usage()
		return review.ExitIncomplete
	}
	plan, planErr := os.ReadFile(*planPath)
	inventory, inventoryErr := os.ReadFile(*inventoryPath)
	var report review.Report
	switch {
	case planErr != nil:
		report = review.Invalid("could not read plan file")
	case inventoryErr != nil:
		report = review.Invalid("could not read inventory file")
	default:
		report = review.Analyze(plan, inventory)
	}
	if err := review.Render(out, *format, report); err != nil {
		fmt.Fprintln(stderr, "Could not write review.")
		return review.ExitIncomplete
	}
	return report.ExitCode()
}
