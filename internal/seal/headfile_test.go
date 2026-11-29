package seal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

func TestHeadFormatParseRoundTrip(t *testing.T) {
	for _, ref := range []HeadRef{{Seq: -1}, {Seq: 0, CID: blockCID(t, "genesis")}, {Seq: 42, CID: blockCID(t, "batch 42")}} {
		data, err := FormatHead(ref)
		if err != nil {
			t.Fatalf("FormatHead(%+v): %v", ref, err)
		}
		got, err := ParseHead(data)
		if err != nil {
			t.Fatalf("ParseHead(%s): %v", data, err)
		}
		if got.Seq != ref.Seq || !got.CID.Equals(ref.CID) {
			t.Errorf("round trip %+v -> %s -> %+v", ref, data, got)
		}
	}
}

func TestParseHeadRejects(t *testing.T) {
	good := blockCID(t, "batch 5").String()
	weak, err := cid.Prefix{Version: 1, Codec: cid.DagJSON, MhType: multihash.SHA1, MhLength: -1}.Sum([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		input string
	}{
		{name: "not json", input: `head`},
		{name: "empty", input: ``},
		{name: "unknown key", input: `{"v":1,"seq":5,"cid":"` + good + `","extra":1}`},
		{name: "version 2", input: `{"v":2,"seq":5,"cid":"` + good + `"}`},
		{name: "missing version", input: `{"seq":5,"cid":"` + good + `"}`},
		{name: "missing seq", input: `{"v":1,"cid":"` + good + `"}`},
		{name: "seq below -1", input: `{"v":1,"seq":-2,"cid":"` + good + `"}`},
		{name: "empty chain with cid", input: `{"v":1,"seq":-1,"cid":"` + good + `"}`},
		{name: "head without cid", input: `{"v":1,"seq":5}`},
		{name: "invalid cid", input: `{"v":1,"seq":5,"cid":"not-a-cid"}`},
		{name: "cid with another hash function", input: `{"v":1,"seq":5,"cid":"` + weak.String() + `"}`},
		{name: "trailing data", input: `{"v":1,"seq":-1} {"v":1,"seq":-1}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseHead([]byte(tt.input)); !errors.Is(err, ErrCorruptHead) {
				t.Errorf("ParseHead(%q) = %v, want %v", tt.input, err, ErrCorruptHead)
			}
		})
	}
}

func TestHeadFileWriteRead(t *testing.T) {
	dir := t.TempDir()
	for _, ref := range []HeadRef{{Seq: 0, CID: blockCID(t, "genesis")}, {Seq: 1, CID: blockCID(t, "batch 1")}} {
		if err := WriteHeadFile(dir, ref); err != nil {
			t.Fatalf("WriteHeadFile: %v", err)
		}
		got, err := ReadHeadFile(dir)
		if err != nil {
			t.Fatalf("ReadHeadFile: %v", err)
		}
		if got.Seq != ref.Seq || !got.CID.Equals(ref.CID) {
			t.Errorf("read %+v, want %+v", got, ref)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "head" {
		t.Errorf("directory holds %v, want only the head file", names(entries))
	}
	info, err := os.Stat(filepath.Join(dir, "head"))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("head file mode %o, want 600", mode)
	}
}

func names(entries []os.DirEntry) []string {
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestReadHeadFileErrors(t *testing.T) {
	if _, err := ReadHeadFile(t.TempDir()); !errors.Is(err, ErrNoHeadFile) {
		t.Errorf("missing head file: %v, want %v", err, ErrNoHeadFile)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "head"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHeadFile(dir); !errors.Is(err, ErrCorruptHead) {
		t.Errorf("garbage head file: %v, want %v", err, ErrCorruptHead)
	}
}

func TestInitHeadFile(t *testing.T) {
	dir := t.TempDir()
	if err := InitHeadFile(dir); err != nil {
		t.Fatalf("InitHeadFile: %v", err)
	}
	got, err := ReadHeadFile(dir)
	if err != nil || got.Seq != -1 || got.CID.Defined() {
		t.Fatalf("after init: %+v, %v; want the empty-chain head", got, err)
	}

	ref := HeadRef{Seq: 7, CID: blockCID(t, "batch 7")}
	if err := WriteHeadFile(dir, ref); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "head"))
	if err != nil {
		t.Fatal(err)
	}
	if err := InitHeadFile(dir); !errors.Is(err, ErrHeadExists) {
		t.Errorf("InitHeadFile over an existing head = %v, want %v", err, ErrHeadExists)
	}
	after, err := os.ReadFile(filepath.Join(dir, "head"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("existing head changed by a refused init: %s -> %s", before, after)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("refused init left files behind: %v", names(entries))
	}
}

func TestWriteHeadFileFailureLeavesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	if err := WriteHeadFile(dir, HeadRef{Seq: 0, CID: blockCID(t, "genesis")}); err == nil {
		t.Error("write into a missing directory succeeded")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("failed write created %s", dir)
	}
}
