package main

import "fmt"

type outcome struct {
	stdout string
	stderr string
	code   int
}

const usage = `Usage: cairn <command>

Commands:
  version   print the cairn version
  help      show this help
`

func dispatch(args []string, version string) outcome {
	if len(args) == 0 {
		return outcome{stderr: usage, code: 2}
	}
	switch args[0] {
	case "version":
		if len(args) > 1 {
			return outcome{stderr: "cairn version: takes no arguments\n", code: 2}
		}
		return outcome{stdout: fmt.Sprintf("cairn %s\n", version)}
	case "help", "-h", "--help":
		return outcome{stdout: usage}
	default:
		return outcome{stderr: fmt.Sprintf("cairn: unknown command %q\n%s", args[0], usage), code: 2}
	}
}
