package main

import (
	"flag"
	"fmt"
	"io"

	"melonlorrd/cairn/internal/config"
)

type outcome struct {
	stdout string
	stderr string
	code   int
}

// plan is what the shell carries out: a command with its parsed flags, or, for commands with no
// effects (help, version, usage errors), the finished outcome.
type plan struct {
	cmd      string
	config   string
	explicit bool
	out      outcome
}

const usage = `Usage: cairn <command> [flags]

Commands:
  init      create the node key and an empty chain in the state directory
  version   print the cairn version
  help      show this help

Flags for init:
  --config PATH   configuration file (default /etc/cairn/cairn.yaml)
`

func dispatch(args []string, version string) plan {
	if len(args) == 0 {
		return plan{out: outcome{stderr: usage, code: 2}}
	}
	switch args[0] {
	case "version":
		if len(args) > 1 {
			return plan{out: outcome{stderr: "cairn version: takes no arguments\n", code: 2}}
		}
		return plan{out: outcome{stdout: fmt.Sprintf("cairn %s\n", version)}}
	case "help", "-h", "--help":
		return plan{out: outcome{stdout: usage}}
	case "init":
		return parseInit(args[1:])
	default:
		return plan{out: outcome{stderr: fmt.Sprintf("cairn: unknown command %q\n%s", args[0], usage), code: 2}}
	}
}

// The flag set writes nowhere: usage errors become an outcome, so parsing stays free of I/O.
func parseInit(args []string) plan {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", config.DefaultPath, "")
	if err := fs.Parse(args); err != nil {
		return plan{out: outcome{stderr: fmt.Sprintf("cairn init: %v\n%s", err, usage), code: 2}}
	}
	if fs.NArg() > 0 {
		return plan{out: outcome{stderr: fmt.Sprintf("cairn init: unexpected argument %q\n%s", fs.Arg(0), usage), code: 2}}
	}
	explicit := false
	fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "config" })
	return plan{cmd: "init", config: *path, explicit: explicit}
}
