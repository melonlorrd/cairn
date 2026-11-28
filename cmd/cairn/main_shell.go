package main

import (
	"fmt"
	"os"
)

// Set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	o := dispatch(os.Args[1:], version)
	code := o.code
	if _, err := os.Stdout.WriteString(o.stdout); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "cairn: write stdout: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	// Nowhere left to report a failed stderr write.
	_, _ = os.Stderr.WriteString(o.stderr)
	os.Exit(code)
}
