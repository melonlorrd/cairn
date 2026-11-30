package main

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p/core/peer"

	"melonlorrd/cairn/internal/event"
	"melonlorrd/cairn/internal/nodekey"
	"melonlorrd/cairn/internal/seal"
	"melonlorrd/cairn/internal/store"
	"melonlorrd/cairn/internal/verify"
)

type chain struct {
	dir    string
	env    map[string]string
	cids   []cid.Cid
	blocks [][]byte
	id     peer.ID
}

func sealedChain(t *testing.T, n int) chain {
	t.Helper()
	dir, env := stateEnv(t)
	if out := runInit(absentConfig(t), false, env); out.code != 0 {
		t.Fatalf("init: %s", out.stderr)
	}
	key, err := nodekey.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := chain{dir: dir, env: env}
	if c.id, err = peer.IDFromPrivateKey(key); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	prev := cid.Undef
	for seq := range n {
		b, err := seal.Sign(seal.Batch{
			V: seal.Version, Seq: int64(seq), Prev: prev, TSStart: t0, TSEnd: t0,
			Events: []event.Event{{TS: t0, Host: "web-1", Source: "auth", Action: "unparsed", Raw: fmt.Sprint("line ", seq)}},
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		data, err := seal.Encode(b)
		if err != nil {
			t.Fatal(err)
		}
		if prev, err = st.Put(context.Background(), data); err != nil {
			t.Fatal(err)
		}
		c.cids, c.blocks = append(c.cids, prev), append(c.blocks, data)
		if err := seal.WriteHeadFile(dir, seal.HeadRef{Seq: int64(seq), CID: prev}); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func (c chain) verify(t *testing.T, args ...string) outcome {
	t.Helper()
	p := dispatch(append([]string{"verify", "--config", absentConfig(t)}, args...), "dev")
	p.explicit = false
	if p.cmd != "verify" {
		t.Fatalf("dispatch %v: %+v", args, p.out)
	}
	return runVerify(p, c.env)
}

func (c chain) blockFile(t *testing.T, i int) string {
	t.Helper()
	var found string
	err := filepath.WalkDir(filepath.Join(c.dir, "blocks"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if data, err := os.ReadFile(path); err == nil && bytes.Equal(data, c.blocks[i]) {
			found = path
		}
		return nil
	})
	if err != nil || found == "" {
		t.Fatalf("block %d not found on disk (%v)", i, err)
	}
	return found
}

func TestVerifyIntactChain(t *testing.T) {
	c := sealedChain(t, 3)
	out := c.verify(t)
	if out.code != 0 {
		t.Fatalf("exit %d: %s", out.code, out.stderr)
	}
	for _, want := range []string{c.cids[2].String(), c.cids[0].String(), "batches: 3", c.id.String(), "seq 2"} {
		if !strings.Contains(out.stdout, want) {
			t.Errorf("summary %q lacks %q", out.stdout, want)
		}
	}
	if out := c.verify(t, "--head", c.cids[1].String()); out.code != 0 || !strings.Contains(out.stdout, "batches: 2") {
		t.Errorf("--head at batch 1: exit %d %q, want 2 batches", out.code, out.stdout)
	}
}

func TestVerifyFailures(t *testing.T) {
	tests := []struct {
		name string
		args func(c chain) []string
		harm func(t *testing.T, c chain)
		want string
	}{
		{name: "another node id", want: verify.ErrUnexpectedNode.Error(), args: func(c chain) []string {
			return []string{"--node", "12D3KooWK99VoVxNE7XzyBwXEzW7xhK7Gpv85r9F3V3fyKSUKPH5"}
		}},
		{name: "checkpoint cid differs", want: verify.ErrHeadMismatch.Error(), args: func(c chain) []string {
			return []string{"--expect", "seq=1,cid=" + c.cids[0].String()}
		}},
		{name: "checkpoint beyond head", want: verify.ErrHeadMismatch.Error(), args: func(c chain) []string {
			return []string{"--expect", "seq=9,cid=" + c.cids[0].String()}
		}},
		{name: "block edited on disk", want: verify.ErrCIDMismatch.Error(), harm: func(t *testing.T, c chain) {
			path := c.blockFile(t, 1)
			if err := os.WriteFile(path, bytes.Replace(c.blocks[1], []byte("line 1"), []byte("line X"), 1), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "block deleted", want: verify.ErrMissingBlock.Error(), harm: func(t *testing.T, c chain) {
			if err := os.Remove(c.blockFile(t, 1)); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := sealedChain(t, 3)
			var args []string
			if tt.args != nil {
				args = tt.args(c)
			}
			if tt.harm != nil {
				tt.harm(t, c)
			}
			out := c.verify(t, args...)
			if out.code != 1 || !strings.Contains(out.stderr, tt.want) {
				t.Errorf("exit %d %q, want 1 mentioning %q", out.code, out.stderr, tt.want)
			}
		})
	}
	t.Run("matching checkpoint passes", func(t *testing.T) {
		c := sealedChain(t, 3)
		if out := c.verify(t, "--expect", "seq=1,cid="+c.cids[1].String()); out.code != 0 {
			t.Errorf("exit %d %q", out.code, out.stderr)
		}
	})
}

func TestVerifyEmptyChain(t *testing.T) {
	c := sealedChain(t, 0)
	out := c.verify(t)
	if out.code != 0 || !strings.Contains(out.stdout, "nothing sealed yet") {
		t.Errorf("exit %d %q %q, want 0 saying nothing is sealed yet", out.code, out.stdout, out.stderr)
	}
}

func TestVerifyWithoutKey(t *testing.T) {
	c := sealedChain(t, 1)
	if err := os.Remove(filepath.Join(c.dir, nodekey.FileName)); err != nil {
		t.Fatal(err)
	}
	if out := c.verify(t); out.code != 1 || !strings.Contains(out.stderr, "cairn init") {
		t.Errorf("exit %d %q, want 1 with the cairn init hint", out.code, out.stderr)
	}
	if out := c.verify(t, "--node", c.id.String()); out.code != 0 {
		t.Errorf("with --node and no key: exit %d %q, want 0", out.code, out.stderr)
	}
}

func TestVerifyBadConfig(t *testing.T) {
	c := sealedChain(t, 1)
	path := filepath.Join(t.TempDir(), "cairn.yaml")
	if err := os.WriteFile(path, []byte("stat_dir: /x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := dispatch([]string{"verify", "--config", path}, "dev")
	if out := runVerify(p, c.env); out.code != 2 || !strings.Contains(out.stderr, "stat_dir") {
		t.Errorf("exit %d %q, want 2 naming the unknown key", out.code, out.stderr)
	}
}
