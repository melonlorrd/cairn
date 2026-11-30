package collect

import (
	"context"
	"log/slog"
	"time"

	"melonlorrd/cairn/internal/seal"
)

const maxLineBytes = 64 << 10

// Sending blocks while the sealer stores a batch; Run then doesn't poll, so unread lines wait in
// the log file. Traditional timestamps are read as UTC (see docs/log.md).
func Run(ctx context.Context, src Source, cursor *seal.Segment, lines chan<- seal.Line, ticks <-chan time.Time, now func() time.Time, log *slog.Logger) error {
	t, err := OpenTailer(src, cursor, maxLineBytes, log)
	if err != nil {
		return err
	}
	defer func() { _ = t.Close() }()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticks:
		}
		got, err := t.Poll()
		if err != nil {
			return err
		}
		arrival := now()
		for _, l := range got {
			line := seal.Line{Source: l.Source, File: l.File, From: l.From, To: l.To, Event: ParseLine(src.Name, l.Text, arrival, time.UTC)}
			select {
			case lines <- line:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}
