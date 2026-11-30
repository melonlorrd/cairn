package main

import (
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p/core/peer"

	"melonlorrd/cairn/internal/config"
	"melonlorrd/cairn/internal/verify"
)

type outcome struct {
	stdout string
	stderr string
	code   int
}

// plan is what the shell carries out: a command with its parsed flags, or, for commands with no
// effects (help, version, usage errors), the finished outcome.
type plan struct {
	cmd         string
	config      string
	explicit    bool
	node        peer.ID
	head        cid.Cid
	checkpoints []verify.Checkpoint
	out         outcome
}

const usage = `Usage: cairn <command> [flags]

Commands:
  init      create the node key and an empty chain in the state directory
  run       seal the configured logs until stopped (SIGTERM or SIGINT)
  verify    walk the chain from its head and check every batch
  version   print the cairn version
  help      show this help

Flags for init and run:
  --config PATH   configuration file (default /etc/cairn/cairn.yaml)

Flags for verify:
  --config PATH           configuration file (default /etc/cairn/cairn.yaml)
  --node ID               expected node ID (default: from the local key; an ID recorded
                          off this machine at init time is the stronger check)
  --head CID              start from this batch instead of the head file
  --expect seq=N,cid=C    the batch at seq N must be C; repeatable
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
	case "verify":
		return parseVerify(args[1:])
	case "run":
		return parseRun(args[1:])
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

func parseRun(args []string) plan {
	p := parseInit(args)
	if p.cmd == "init" {
		p.cmd = "run"
	}
	return p
}

func parseVerify(args []string) plan {
	var p plan
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", config.DefaultPath, "")
	fs.Func("node", "", func(s string) (err error) { p.node, err = peer.Decode(s); return err })
	fs.Func("head", "", func(s string) (err error) { p.head, err = cid.Decode(s); return err })
	fs.Func("expect", "", func(s string) error {
		cp, err := parseCheckpoint(s)
		p.checkpoints = append(p.checkpoints, cp)
		return err
	})
	if err := fs.Parse(args); err != nil {
		return plan{out: outcome{stderr: fmt.Sprintf("cairn verify: %v\n%s", err, usage), code: 2}}
	}
	if fs.NArg() > 0 {
		return plan{out: outcome{stderr: fmt.Sprintf("cairn verify: unexpected argument %q\n%s", fs.Arg(0), usage), code: 2}}
	}
	fs.Visit(func(f *flag.Flag) { p.explicit = p.explicit || f.Name == "config" })
	p.cmd, p.config = "verify", *path
	return p
}

// Exactly "seq=N,cid=C": one fixed form is easy to copy from a report and hard to misread.
func parseCheckpoint(s string) (verify.Checkpoint, error) {
	seqPart, cidPart, ok := strings.Cut(s, ",")
	seqStr, okSeq := strings.CutPrefix(seqPart, "seq=")
	cidStr, okCID := strings.CutPrefix(cidPart, "cid=")
	if !ok || !okSeq || !okCID {
		return verify.Checkpoint{}, fmt.Errorf("want seq=N,cid=C, got %q", s)
	}
	seq, err := strconv.ParseInt(seqStr, 10, 64)
	if err != nil || seq < 0 {
		return verify.Checkpoint{}, fmt.Errorf("seq %q is not a non-negative integer", seqStr)
	}
	c, err := cid.Decode(cidStr)
	if err != nil {
		return verify.Checkpoint{}, fmt.Errorf("cid %q: %w", cidStr, err)
	}
	return verify.Checkpoint{Seq: seq, CID: c}, nil
}
