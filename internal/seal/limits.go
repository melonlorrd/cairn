package seal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ipld/go-ipld-prime/codec/dagjson"
	"github.com/ipld/go-ipld-prime/datamodel"
	"github.com/ipld/go-ipld-prime/fluent/qp"
	"github.com/ipld/go-ipld-prime/node/basicnode"

	"melonlorrd/cairn/internal/event"
)

// MaxBlockBytes is kubo's default block size limit; larger batches can't be fetched by holders.
const MaxBlockBytes = 1 << 20

const (
	reservedPrefix = "cairn."
	// headroom covers the batch around one event: header, cursor, clock, node_id, sig.
	headroom = 16 << 10
	// The worst case assumes every byte encodes as 6 (a control byte becomes \u0001), field names
	// up to 64 bytes and host/source/action up to 256 bytes. Those are parser and config constants,
	// not attacker input; an event that breaks the assumption fails with ErrEventTooLarge.
	maxEscape      = 6
	maxKeyLen      = 64
	maxShortString = 256
)

var (
	ErrBadConfig     = errors.New("invalid sealer config")
	ErrReservedField = errors.New("reserved field name")
	ErrTooManyFields = errors.New("too many fields")
	ErrEventTooLarge = errors.New("event too large for a batch")
)

type Config struct {
	Window         time.Duration
	Idle           time.Duration
	MaxBytes       int
	MaxRaw         int
	MaxFields      int
	MaxFieldValue  int
	MaxFieldsTotal int
	FieldPriority  map[string]map[string]Priority // source -> field -> priority; absent fields are normal
}

type Priority int

const (
	PriorityLow      Priority = -1
	PriorityNormal   Priority = 0
	PriorityCritical Priority = 1
)

func DefaultConfig() Config {
	return Config{
		Window:         10 * time.Second,
		Idle:           60 * time.Second,
		MaxBytes:       512 << 10,
		MaxRaw:         16 << 10,
		MaxFields:      32,
		MaxFieldValue:  4 << 10,
		MaxFieldsTotal: 8 << 10,
	}
}

func (c Config) Validate() error {
	switch {
	case c.Window <= 0:
		return fmt.Errorf("%w: window %s must be positive", ErrBadConfig, c.Window)
	case c.Idle < c.Window:
		return fmt.Errorf("%w: idle %s is shorter than window %s", ErrBadConfig, c.Idle, c.Window)
	case c.MaxBytes <= 0 || c.MaxBytes > MaxBlockBytes:
		return fmt.Errorf("%w: max batch size %d must be in 1..%d", ErrBadConfig, c.MaxBytes, MaxBlockBytes)
	case c.MaxRaw <= 0 || c.MaxFields <= 0 || c.MaxFieldValue <= 0:
		return fmt.Errorf("%w: raw, field count and field value limits must be positive", ErrBadConfig)
	case c.MaxFieldValue > c.MaxFieldsTotal:
		return fmt.Errorf("%w: field value limit %d exceeds fields total %d", ErrBadConfig, c.MaxFieldValue, c.MaxFieldsTotal)
	case worstCaseEventBytes(c)+headroom > c.MaxBytes:
		return fmt.Errorf("%w: worst-case event (%d bytes) plus headroom doesn't fit max batch size %d", ErrBadConfig, worstCaseEventBytes(c), c.MaxBytes)
	}
	for src, schema := range c.FieldPriority {
		for field, p := range schema {
			if !slices.Contains(tiers, p) {
				return fmt.Errorf("%w: source %q field %q has unknown priority %d", ErrBadConfig, src, field, p)
			}
		}
	}
	return nil
}

func worstCaseEventBytes(c Config) int {
	marker := len(elisionMarker(math.MaxInt64))
	content := c.MaxRaw + marker +
		c.MaxFieldsTotal + c.MaxFields*(maxKeyLen+marker) +
		3*maxShortString +
		256 + // ts, cairn.raw_len, cairn.raw_sha256
		(c.MaxFields+8)*8 // quotes, colons, commas, braces
	return maxEscape * content
}

// prepareEvent enforces the per-event limits once, when a line arrives, and returns the event's
// encoded size so the batcher never has to re-encode a pending batch to measure it.
func prepareEvent(e event.Event, c Config) (event.Event, int, error) {
	if err := validateEvent(e); err != nil {
		return event.Event{}, 0, err
	}
	if len(e.Fields) > c.MaxFields {
		return event.Event{}, 0, fmt.Errorf("%w: %d, limit %d", ErrTooManyFields, len(e.Fields), c.MaxFields)
	}
	for k := range e.Fields {
		if strings.HasPrefix(k, reservedPrefix) {
			return event.Event{}, 0, fmt.Errorf("%w: %q", ErrReservedField, k)
		}
	}

	out := e
	out.Fields = fitFields(e.Fields, c.FieldPriority[e.Source], c.MaxFieldValue, c.MaxFieldsTotal)
	if len(e.Raw) > c.MaxRaw {
		out.Raw = elide(e.Raw, c.MaxRaw)
		if out.Fields == nil {
			out.Fields = make(map[string]string, 2)
		}
		sum := sha256.Sum256([]byte(e.Raw))
		out.Fields[reservedPrefix+"raw_len"] = strconv.Itoa(len(e.Raw))
		out.Fields[reservedPrefix+"raw_sha256"] = hex.EncodeToString(sum[:])
	}

	size, err := eventSize(out)
	if err != nil {
		return event.Event{}, 0, err
	}
	if size+headroom > c.MaxBytes {
		return event.Event{}, 0, fmt.Errorf("%w: %d bytes encoded", ErrEventTooLarge, size)
	}
	return out, size, nil
}

var tiers = []Priority{PriorityCritical, PriorityNormal, PriorityLow}

// fitFields caps each value at perValue, then spends the total budget tier by tier: critical
// fields first, then normal, then low. Within a tier the budget is shared fairly: short values
// are never cut and the longest shrink to the same length. A tier the budget doesn't reach is
// cut to just the marker. The result depends only on lengths and priorities, never on map order.
func fitFields(fields map[string]string, priority map[string]Priority, perValue, total int) map[string]string {
	if len(fields) == 0 {
		return fields
	}
	remaining := total
	limit := make(map[Priority]int, len(tiers))
	for _, tier := range tiers {
		var lengths []int
		for k, v := range fields {
			if priority[k] == tier {
				lengths = append(lengths, min(len(v), perValue))
			}
		}
		level := waterLevel(lengths, remaining)
		limit[tier] = min(perValue, level)
		for _, l := range lengths {
			remaining -= min(l, limit[tier])
		}
		if level != math.MaxInt {
			remaining = 0 // a tier that had to be cut used the budget; rounding leftovers don't leak down
		}
	}
	out := make(map[string]string, len(fields))
	for k, v := range fields {
		out[k] = elide(v, limit[priority[k]])
	}
	return out
}

// waterLevel returns a length L with sum(min(l, L)) <= total, keeping every value that fits its
// fair share whole.
func waterLevel(lengths []int, total int) int {
	sorted := slices.Sorted(slices.Values(lengths))
	remaining := total
	for i, l := range sorted {
		share := remaining / (len(sorted) - i)
		if l > share {
			return share
		}
		remaining -= l
	}
	return math.MaxInt
}

// elide keeps the first and last limit/2 bytes of s, cut on UTF-8 character boundaries.
// Keeping the tail defeats padding a line so its payload falls past a head-only cut.
func elide(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	headEnd := limit / 2
	for headEnd > 0 && !utf8.RuneStart(s[headEnd]) {
		headEnd--
	}
	tailStart := len(s) - (limit - limit/2)
	for tailStart < len(s) && !utf8.RuneStart(s[tailStart]) {
		tailStart++
	}
	return s[:headEnd] + elisionMarker(tailStart-headEnd) + s[tailStart:]
}

func elisionMarker(n int) string { return fmt.Sprintf("…[cairn: %d bytes elided]…", n) }

func eventSize(e event.Event) (int, error) {
	n, err := qp.BuildMap(basicnode.Prototype.Any, -1, func(ma datamodel.MapAssembler) { assembleEvent(ma, e) })
	if err != nil {
		return 0, fmt.Errorf("build event: %w", err)
	}
	var buf bytes.Buffer
	if err := dagjson.Encode(n, &buf); err != nil {
		return 0, fmt.Errorf("encode event: %w", err)
	}
	return buf.Len(), nil
}
