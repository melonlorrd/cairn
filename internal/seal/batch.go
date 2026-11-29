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
	Cursor  map[string][]Segment // keyed by source name
	Clock   Clock
	Sig     []byte
}

// Clock is the Linux boot clock at the window's start and end. Unlike TSStart/TSEnd it can't be
// set, so it exposes wall-clock jumps and restarts. Boot is empty where there is no boot clock.
type Clock struct {
	Boot      string // /proc/sys/kernel/random/boot_id
	BootStart int64  // CLOCK_BOOTTIME nanoseconds
	BootEnd   int64
}

type Segment struct {
	File FileID
	From int64
	To   int64
}

type FileID struct {
	Dev         uint64
	Ino         uint64
	Fingerprint []byte // sha2-256 of the file's first line; empty until it has one
}

var (
	ErrVersion         = errors.New("unsupported batch version")
	ErrNegativeSeq     = errors.New("negative seq")
	ErrMissingPrev     = errors.New("non-genesis batch without prev")
	ErrGenesisWithPrev = errors.New("genesis batch with prev")
	ErrInvalidUTF8     = errors.New("string is not valid UTF-8")
	ErrZeroTime        = errors.New("zero timestamp")
	ErrBadCursor       = errors.New("invalid cursor")
	ErrBadClock        = errors.New("invalid clock")
	ErrNonCanonical    = errors.New("non-canonical encoding")
	ErrMalformed       = errors.New("malformed batch")
)
