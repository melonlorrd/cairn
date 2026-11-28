package seal

import (
	"errors"
	"time"

	"github.com/ipfs/go-cid"

	"melonlorrd/cairn/internal/event"
)

const Version = 1

type Batch struct {
	V       int
	Seq     int64
	Prev    cid.Cid // cid.Undef only for genesis
	NodeID  string
	TSStart time.Time
	TSEnd   time.Time
	Events  []event.Event
	Sig     []byte
}

var (
	ErrVersion         = errors.New("unsupported batch version")
	ErrNegativeSeq     = errors.New("negative seq")
	ErrMissingPrev     = errors.New("non-genesis batch without prev")
	ErrGenesisWithPrev = errors.New("genesis batch with prev")
	ErrInvalidUTF8     = errors.New("string is not valid UTF-8")
	ErrZeroTime        = errors.New("zero timestamp")
	ErrNonCanonical    = errors.New("non-canonical encoding")
	ErrMalformed       = errors.New("malformed batch")
)
