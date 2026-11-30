package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/libp2p/go-libp2p/core/peer"

	"melonlorrd/cairn/internal/config"
	"melonlorrd/cairn/internal/nodekey"
	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/store"
	"melonlorrd/cairn/internal/verify"
)

func runVerify(p plan, env map[string]string) outcome {
	fail := func(code int, err error) outcome {
		return outcome{stderr: fmt.Sprintf("cairn verify: %v\n", err), code: code}
	}

	cfg, _, err := config.Load(p.config, p.explicit, env)
	if errors.Is(err, config.ErrBadConfig) {
		return fail(2, err)
	}
	if err != nil {
		return fail(1, err)
	}
	expected := p.node
	if expected == "" {
		key, err := nodekey.Load(cfg.StateDir)
		if err != nil {
			return fail(1, fmt.Errorf("%w (or pass --node)", err))
		}
		if expected, err = peer.IDFromPrivateKey(key); err != nil {
			return fail(1, err)
		}
	}
	head := p.head
	if !head.Defined() {
		ref, err := seal.ReadHeadFile(cfg.StateDir)
		if errors.Is(err, seal.ErrNoHeadFile) {
			return fail(1, fmt.Errorf("%w (run `cairn init`)", err))
		}
		if err != nil {
			return fail(1, err)
		}
		if ref.Empty() {
			return outcome{stdout: fmt.Sprintf("empty chain: nothing sealed yet\nnode:    %s\n", expected)}
		}
		head = ref.CID
	}
	st, err := store.Open(cfg.StateDir)
	if err != nil {
		return fail(1, err)
	}
	sum, err := verify.Walk(context.Background(), st.Get, head, expected, p.checkpoints)
	if err != nil {
		return outcome{stderr: fmt.Sprintf("chain FAILED: %v\n", err), code: 1}
	}
	return outcome{stdout: fmt.Sprintf("chain OK\nhead:    %s (seq %d)\ngenesis: %s\nbatches: %d\nnode:    %s\n",
		sum.Head, sum.HeadSeq, sum.Genesis, sum.Count, sum.NodeID)}
}
