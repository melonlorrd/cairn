package verify

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ipfs/go-cid"
)

type fakeStore struct {
	blocks  map[cid.Cid][]byte
	err     error
	onFetch func(call int)
	calls   int
}

func (f *fakeStore) fetch(_ context.Context, c cid.Cid) ([]byte, error) {
	f.calls++
	if f.onFetch != nil {
		f.onFetch(f.calls)
	}
	if f.err != nil {
		return nil, f.err
	}
	data, ok := f.blocks[c]
	if !ok {
		return nil, fmt.Errorf("fake store: %s: %w", c, ErrMissingBlock)
	}
	return data, nil
}

var linear = []int64{0, 1, 2, 3, 4}

func TestWalkValidChain(t *testing.T) {
	key, id := testKey(t, 1)
	blocks := buildChain(t, key, linear, chainHooks{})
	want, err := walk(t, store(blocks), head(blocks), id, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Walk(context.Background(), (&fakeStore{blocks: store(blocks)}).fetch, head(blocks), id, nil)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if got != want {
		t.Errorf("Walk summary = %+v, want %+v", got, want)
	}
}

func TestWalkMissingBlock(t *testing.T) {
	key, id := testKey(t, 1)
	blocks := buildChain(t, key, linear, chainHooks{})

	t.Run("deleted middle batch", func(t *testing.T) {
		m := store(blocks)
		delete(m, blocks[2].cid)
		_, err := Walk(context.Background(), (&fakeStore{blocks: m}).fetch, head(blocks), id, nil)
		if !errors.Is(err, ErrMissingBlock) {
			t.Fatalf("Walk error = %v, want %v", err, ErrMissingBlock)
		}
		if errors.Is(err, ErrStore) {
			t.Errorf("missing block reported as store error: %v", err)
		}
		for _, want := range []string{blocks[2].cid.String(), "seq 3"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not mention %q", err, want)
			}
		}
	})
	t.Run("missing head", func(t *testing.T) {
		m := store(blocks)
		delete(m, head(blocks))
		_, err := Walk(context.Background(), (&fakeStore{blocks: m}).fetch, head(blocks), id, nil)
		if !errors.Is(err, ErrMissingBlock) {
			t.Fatalf("Walk error = %v, want %v", err, ErrMissingBlock)
		}
		if errors.Is(err, ErrStore) {
			t.Errorf("missing block reported as store error: %v", err)
		}
	})
}

func TestWalkStoreUnreachable(t *testing.T) {
	key, id := testKey(t, 1)
	blocks := buildChain(t, key, linear, chainHooks{})
	down := errors.New("dial kubo: connection refused")
	_, err := Walk(context.Background(), (&fakeStore{blocks: store(blocks), err: down}).fetch, head(blocks), id, nil)
	if !errors.Is(err, ErrStore) || !errors.Is(err, down) {
		t.Errorf("Walk error = %v, want %v wrapping %v", err, ErrStore, down)
	}
	if errors.Is(err, ErrMissingBlock) {
		t.Errorf("store outage reported as missing block: %v", err)
	}
}

func TestWalkCancellation(t *testing.T) {
	key, id := testKey(t, 1)
	blocks := buildChain(t, key, linear, chainHooks{})

	t.Run("before start", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		fs := &fakeStore{blocks: store(blocks)}
		if _, err := Walk(ctx, fs.fetch, head(blocks), id, nil); !errors.Is(err, context.Canceled) {
			t.Errorf("Walk error = %v, want %v", err, context.Canceled)
		}
		if fs.calls != 0 {
			t.Errorf("fetch called %d times, want 0", fs.calls)
		}
	})
	t.Run("mid-walk", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fs := &fakeStore{blocks: store(blocks), onFetch: func(call int) {
			if call == 2 {
				cancel()
			}
		}}
		if _, err := Walk(ctx, fs.fetch, head(blocks), id, nil); !errors.Is(err, context.Canceled) {
			t.Errorf("Walk error = %v, want %v", err, context.Canceled)
		}
		if fs.calls != 2 {
			t.Errorf("fetch called %d times, want 2", fs.calls)
		}
	})
}

func TestWalkPassesStepErrors(t *testing.T) {
	key, id := testKey(t, 1)
	blocks := buildChain(t, key, []int64{0, 1, 2, 4, 5}, chainHooks{})
	_, err := Walk(context.Background(), (&fakeStore{blocks: store(blocks)}).fetch, head(blocks), id, nil)
	if !errors.Is(err, ErrSeqGap) {
		t.Errorf("Walk error = %v, want %v", err, ErrSeqGap)
	}
}
