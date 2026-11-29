package seal

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"

	"melonlorrd/cairn/internal/event"
)

var update = flag.Bool("update", false, "rewrite testdata golden files")

func fixedPrev(t *testing.T) cid.Cid {
	t.Helper()
	c, err := cid.Prefix{Version: 1, Codec: cid.DagJSON, MhType: multihash.SHA2_256, MhLength: -1}.Sum([]byte("cairn golden prev"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func goldenBatch(t *testing.T) Batch {
	t.Helper()
	sig := make([]byte, 64)
	for i := range sig {
		sig[i] = byte(i)
	}
	return Batch{
		V:       Version,
		Seq:     43,
		Prev:    fixedPrev(t),
		NodeID:  "12D3KooWGoldenNode",
		TSStart: time.Date(2026, 11, 25, 17, 40, 0, 0, time.UTC),
		TSEnd:   time.Date(2026, 11, 25, 17, 40, 10, 0, time.UTC),
		Events: []event.Event{
			{
				TS:     time.Date(2026, 11, 25, 17, 40, 1, 123456789, time.UTC),
				Host:   "web-1",
				Source: "auth",
				Action: "ssh_fail",
				Raw:    `Nov 25 17:40:01 web-1 sshd[812]: Failed password for "root" from 203.0.113.7 port 52144 ssh2`,
				Fields: map[string]string{"user": "root", "src_ip": "203.0.113.7", "port": "52144"},
			},
			{
				TS:     time.Date(2026, 11, 25, 17, 40, 2, 0, time.UTC),
				Host:   "web-1",
				Source: "auth",
				Action: "ssh_fail",
				Raw:    "tab\tnewline\nbackslash\\ quote\" é   \x01",
			},
		},
		Cursor: map[string][]Segment{
			"auth": {
				{File: FileID{Dev: 64769, Ino: 1311, Fingerprint: fingerprint("Nov 25 00:00:01 web-1 sshd[1]: first line\n")}, From: 81920, To: 84211},
				{File: FileID{Dev: 64769, Ino: 1402}, From: 0, To: 0},
			},
		},
		Clock: Clock{Boot: "c7a1e2b4-9d3f-4f1a-8b2e-5a6c7d8e9f01", BootStart: 812345678901, BootEnd: 822345678901},
		Sig:   sig,
	}
}

func fingerprint(firstLine string) []byte {
	sum := sha256.Sum256([]byte(firstLine))
	return sum[:]
}

func genesis() Batch {
	return Batch{
		V:       Version,
		Seq:     0,
		NodeID:  "12D3KooWGenesis",
		TSStart: time.Date(2026, 11, 25, 17, 0, 0, 0, time.UTC),
		TSEnd:   time.Date(2026, 11, 25, 17, 0, 10, 0, time.UTC),
		Events:  []event.Event{},
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden (run with -update to create): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s mismatch\n got: %s\nwant: %s", name, got, want)
	}
}

func mustEncode(t *testing.T, b Batch) []byte {
	t.Helper()
	data, err := Encode(b)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return data
}

func TestGolden(t *testing.T) {
	b, err := Sign(goldenBatch(t), testKey(t, 1))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	unsigned, err := EncodeUnsigned(b)
	if err != nil {
		t.Fatalf("EncodeUnsigned: %v", err)
	}
	golden(t, "golden-unsigned.dag-json", unsigned)
	golden(t, "golden-signed.dag-json", mustEncode(t, b))

	c, err := CID(unsigned)
	if err != nil {
		t.Fatalf("CID: %v", err)
	}
	golden(t, "golden.cid", []byte(c.String()))
}

func TestFieldsInsertionOrderIrrelevant(t *testing.T) {
	keys := []string{"user", "src_ip", "port", "a", "Z", "é"}
	var encodings [][]byte
	for _, order := range [][]int{{0, 1, 2, 3, 4, 5}, {5, 4, 3, 2, 1, 0}, {3, 0, 5, 1, 4, 2}} {
		b := goldenBatch(t)
		b.Events[0].Fields = map[string]string{}
		for _, i := range order {
			b.Events[0].Fields[keys[i]] = "v" + keys[i]
		}
		encodings = append(encodings, mustEncode(t, b))
	}
	for i := 1; i < len(encodings); i++ {
		if !bytes.Equal(encodings[0], encodings[i]) {
			t.Errorf("order %d encodes differently:\n%s\n%s", i, encodings[0], encodings[i])
		}
	}
	if !bytes.Contains(encodings[0], []byte(`"Z":"vZ","a":"va","port"`)) {
		t.Errorf("keys not sorted bytewise: %s", encodings[0])
	}
}

func TestRoundTrip(t *testing.T) {
	tests := []struct {
		name  string
		batch Batch
	}{
		{name: "golden", batch: goldenBatch(t)},
		{name: "genesis", batch: genesis()},
		{name: "unsigned", batch: func() Batch { b := goldenBatch(t); b.Sig = nil; return b }()},
		{name: "still alive: empty range", batch: func() Batch {
			b := genesis()
			b.Cursor = map[string][]Segment{"auth": {{File: FileID{Dev: 1, Ino: 2, Fingerprint: fingerprint("x\n")}, From: 500, To: 500}}}
			return b
		}()},
		{name: "clock without cursor", batch: func() Batch {
			b := genesis()
			b.Clock = Clock{Boot: "boot-a", BootStart: 0, BootEnd: 10_000_000_000}
			return b
		}()},
		{name: "inode and dev at or above 2^63", batch: func() Batch {
			b := genesis()
			b.Cursor = map[string][]Segment{"auth": {
				{File: FileID{Dev: math.MaxUint64, Ino: 1 << 63}, From: 0, To: 10},
				{File: FileID{Dev: 1 << 63, Ino: math.MaxUint64}, From: 0, To: 0},
			}}
			return b
		}()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := mustEncode(t, tt.batch)
			got, err := Decode(data)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if !reflect.DeepEqual(got, tt.batch) {
				t.Errorf("decoded batch differs\n got: %+v\nwant: %+v", got, tt.batch)
			}
			again := mustEncode(t, got)
			if !bytes.Equal(again, data) {
				t.Errorf("re-encode differs\n got: %s\nwant: %s", again, data)
			}
		})
	}
}

func TestDecodeRejects(t *testing.T) {
	canonical := string(mustEncode(t, genesis()))
	withCursor := string(mustEncode(t, goldenBatch(t)))
	tests := []struct {
		name  string
		input string
		want  error
	}{
		{name: "trailing whitespace", input: canonical + " ", want: ErrNonCanonical},
		{name: "space after colon", input: strings.Replace(canonical, `"seq":0`, `"seq": 0`, 1), want: ErrNonCanonical},
		{name: "keys out of order", input: `{"v":1,"events":[],"node_id":"12D3KooWGenesis","prev":null,"seq":0,"ts_end":"2026-11-25T17:00:10.000000000Z","ts_start":"2026-11-25T17:00:00.000000000Z"}`, want: ErrNonCanonical},
		{name: "unknown field", input: strings.Replace(canonical, `"seq":0`, `"extra":1,"seq":0`, 1), want: ErrMalformed},
		{name: "duplicate key", input: strings.Replace(canonical, `"seq":0`, `"seq":0,"seq":0`, 1), want: ErrMalformed},
		{name: "seq wrong type", input: strings.Replace(canonical, `"seq":0`, `"seq":"0"`, 1), want: ErrMalformed},
		{name: "timestamp without nanos", input: strings.Replace(canonical, `17:00:00.000000000Z`, `17:00:00Z`, 1), want: ErrNonCanonical},
		{name: "version 2", input: strings.Replace(canonical, `"v":1`, `"v":2`, 1), want: ErrVersion},
		{name: "negative seq", input: strings.Replace(canonical, `"seq":0`, `"seq":-1`, 1), want: ErrNegativeSeq},
		{name: "seq 1 with null prev", input: strings.Replace(canonical, `"seq":0`, `"seq":1`, 1), want: ErrMissingPrev},
		{name: "not json", input: `{`, want: ErrMalformed},
		{name: "zero ts_start", input: strings.Replace(canonical, `2026-11-25T17:00:00.000000000Z`, `0001-01-01T00:00:00.000000000Z`, 1), want: ErrZeroTime},
		{name: "unknown key in segment", input: strings.Replace(withCursor, `"from":81920`, `"extra":1,"from":81920`, 1), want: ErrMalformed},
		{name: "unknown key in file", input: strings.Replace(withCursor, `"dev":64769`, `"dev":64769,"extra":1`, 1), want: ErrMalformed},
		{name: "from as string", input: strings.Replace(withCursor, `"from":81920`, `"from":"81920"`, 1), want: ErrMalformed},
		{name: "empty segment list", input: strings.Replace(withCursor, `"cursor":{"auth":[`, `"cursor":{"auth":[],"syslog":[`, 1), want: ErrBadCursor},
		{name: "unknown key in clock", input: strings.Replace(withCursor, `"boot_end":822345678901`, `"boot_end":822345678901,"extra":1`, 1), want: ErrMalformed},
		{name: "boot_start as string", input: strings.Replace(withCursor, `"boot_start":812345678901`, `"boot_start":"812345678901"`, 1), want: ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Decode([]byte(tt.input))
			if !errors.Is(err, tt.want) {
				t.Errorf("Decode error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestEncodeRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Batch)
		want   error
	}{
		{name: "version 0", mutate: func(b *Batch) { b.V = 0 }, want: ErrVersion},
		{name: "negative seq", mutate: func(b *Batch) { b.Seq = -1 }, want: ErrNegativeSeq},
		{name: "non-genesis without prev", mutate: func(b *Batch) { b.Prev = cid.Undef }, want: ErrMissingPrev},
		{name: "genesis with prev", mutate: func(b *Batch) { b.Seq = 0 }, want: ErrGenesisWithPrev},
		{name: "invalid utf8 node_id", mutate: func(b *Batch) { b.NodeID = "node\xff" }, want: ErrInvalidUTF8},
		{name: "invalid utf8 host", mutate: func(b *Batch) { b.Events[0].Host = "h\xff" }, want: ErrInvalidUTF8},
		{name: "invalid utf8 source", mutate: func(b *Batch) { b.Events[0].Source = "s\xff" }, want: ErrInvalidUTF8},
		{name: "invalid utf8 action", mutate: func(b *Batch) { b.Events[0].Action = "a\xff" }, want: ErrInvalidUTF8},
		{name: "invalid utf8 raw", mutate: func(b *Batch) { b.Events[0].Raw = "user \xff root" }, want: ErrInvalidUTF8},
		{name: "invalid utf8 field key", mutate: func(b *Batch) { b.Events[0].Fields["k\xff"] = "v" }, want: ErrInvalidUTF8},
		{name: "invalid utf8 field value", mutate: func(b *Batch) { b.Events[0].Fields["user"] = "r\xffot" }, want: ErrInvalidUTF8},
		{name: "zero ts_start", mutate: func(b *Batch) { b.TSStart = time.Time{} }, want: ErrZeroTime},
		{name: "zero ts_end", mutate: func(b *Batch) { b.TSEnd = time.Time{} }, want: ErrZeroTime},
		{name: "zero event ts", mutate: func(b *Batch) { b.Events[1].TS = time.Time{} }, want: ErrZeroTime},
		{name: "cursor to before from", mutate: func(b *Batch) { b.Cursor["auth"][0].To = 100 }, want: ErrBadCursor},
		{name: "cursor negative from", mutate: func(b *Batch) { b.Cursor["auth"][1].From = -1 }, want: ErrBadCursor},
		{name: "cursor 31-byte fingerprint", mutate: func(b *Batch) { b.Cursor["auth"][0].File.Fingerprint = make([]byte, 31) }, want: ErrBadCursor},
		{name: "cursor empty source name", mutate: func(b *Batch) { b.Cursor[""] = b.Cursor["auth"] }, want: ErrBadCursor},
		{name: "cursor invalid utf8 source name", mutate: func(b *Batch) { b.Cursor["a\xff"] = b.Cursor["auth"] }, want: ErrInvalidUTF8},
		{name: "cursor empty segment list", mutate: func(b *Batch) { b.Cursor["syslog"] = []Segment{} }, want: ErrBadCursor},
		{name: "clock end before start", mutate: func(b *Batch) { b.Clock.BootEnd = b.Clock.BootStart - 1 }, want: ErrBadClock},
		{name: "clock negative start", mutate: func(b *Batch) { b.Clock.BootStart = -1 }, want: ErrBadClock},
		{name: "clock numbers without boot id", mutate: func(b *Batch) { b.Clock.Boot = "" }, want: ErrBadClock},
		{name: "clock invalid utf8 boot id", mutate: func(b *Batch) { b.Clock.Boot = "boot\xff" }, want: ErrInvalidUTF8},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := goldenBatch(t)
			tt.mutate(&b)
			if _, err := Encode(b); !errors.Is(err, tt.want) {
				t.Errorf("Encode error = %v, want %v", err, tt.want)
			}
			if _, err := EncodeUnsigned(b); !errors.Is(err, tt.want) {
				t.Errorf("EncodeUnsigned error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestNoCursorNoKey(t *testing.T) {
	if data := mustEncode(t, genesis()); bytes.Contains(data, []byte(`"cursor"`)) {
		t.Errorf("batch without cursor encodes a cursor key: %s", data)
	}
}

func TestNoClockNoKey(t *testing.T) {
	if data := mustEncode(t, genesis()); bytes.Contains(data, []byte(`"clock"`)) {
		t.Errorf("batch without clock encodes a clock key: %s", data)
	}
}

func TestGenesisEncodesNullPrev(t *testing.T) {
	data := mustEncode(t, genesis())
	if !bytes.Contains(data, []byte(`"prev":null`)) {
		t.Errorf("genesis prev not null: %s", data)
	}
}

func TestUnsignedExcludesSig(t *testing.T) {
	b := goldenBatch(t)
	unsigned, err := EncodeUnsigned(b)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(unsigned, []byte(`"sig"`)) {
		t.Errorf("unsigned encoding contains sig: %s", unsigned)
	}
	if !bytes.Contains(mustEncode(t, b), []byte(`"sig":{"/":{"bytes":`)) {
		t.Errorf("signed encoding lacks sig as DAG-JSON bytes")
	}

	c1, err := CID(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	b.Sig = []byte("different signature")
	unsigned2, err := EncodeUnsigned(b)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := CID(unsigned2)
	if err != nil {
		t.Fatal(err)
	}
	if !c1.Equals(c2) {
		t.Errorf("CID depends on sig: %s vs %s", c1, c2)
	}
}

func TestCIDParameters(t *testing.T) {
	c, err := CID([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	p := c.Prefix()
	if p.Version != 1 || p.Codec != cid.DagJSON || p.MhType != multihash.SHA2_256 {
		t.Errorf("prefix = %+v, want CIDv1 dag-json sha2-256", p)
	}
}
