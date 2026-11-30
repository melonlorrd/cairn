package main

import (
	"fmt"
	"os"
	"strings"
)

// Set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	p := dispatch(os.Args[1:], version)
	o := p.out
	switch p.cmd {
	case "init":
		o = runInit(p.config, p.explicit, environ())
	case "verify":
		o = runVerify(p, environ())
	case "run":
		o = runCmd(p, environ())
	}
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

func environ() map[string]string {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	return env
}
