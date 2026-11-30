package collect

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"melonlorrd/cairn/internal/seal"
)

type rawLine struct {
	from, to int64
	text     []byte
}

// A line whose content exceeds maxLine without a newline is emitted at maxLine bytes so memory
// stays bounded; it's the only case where a line's range doesn't end on a newline.
func splitLines(buf []byte, base int64, maxLine int) ([]rawLine, []byte) {
	var lines []rawLine
	for {
		i := bytes.IndexByte(buf, '\n')
		switch {
		case i >= 0 && i <= maxLine:
			lines = append(lines, rawLine{from: base, to: base + int64(i) + 1, text: buf[:i:i]})
			buf, base = buf[i+1:], base+int64(i)+1
		case len(buf) > maxLine:
			lines = append(lines, rawLine{from: base, to: base + int64(maxLine), text: buf[:maxLine:maxLine]})
			buf, base = buf[maxLine:], base+int64(maxLine)
		default:
			return lines, buf
		}
	}
}

func fingerprint(head []byte) []byte {
	i := bytes.IndexByte(head, '\n')
	if i < 0 {
		return nil
	}
	sum := sha256.Sum256(head[:i+1])
	return sum[:]
}

type observed struct {
	name string
	id   seal.FileID
	size int64
}

// resume says where reading continues after a restart: optionally the rest of a rotated file
// first, then the current file. A non-empty gap means coverage breaks and is logged.
type resume struct {
	finish    *observed
	finishAt  int64
	currentAt int64
	gap       string
}

func resumeFrom(cursor *seal.Segment, current *observed, rotated []observed) resume {
	if cursor == nil {
		return resume{}
	}
	if current != nil && matches(cursor.File, current.id) {
		if current.size < cursor.To {
			return resume{gap: fmt.Sprintf("%s shrank to %d bytes, below the sealed offset %d", current.name, current.size, cursor.To)}
		}
		return resume{currentAt: cursor.To}
	}
	for _, r := range rotated {
		if matches(cursor.File, r.id) {
			if r.size < cursor.To {
				return resume{gap: fmt.Sprintf("%s shrank to %d bytes, below the sealed offset %d", r.name, r.size, cursor.To)}
			}
			return resume{finish: &r, finishAt: cursor.To}
		}
	}
	return resume{gap: "the sealed file is neither the current log nor a rotated one"}
}

// An empty sealed fingerprint (the file had no first line yet) can only be matched by device and
// inode, a known gap; otherwise all three must agree, which catches inode reuse and copytruncate.
func matches(sealed, seen seal.FileID) bool {
	if sealed.Dev != seen.Dev || sealed.Ino != seen.Ino {
		return false
	}
	return len(sealed.Fingerprint) == 0 || bytes.Equal(sealed.Fingerprint, seen.Fingerprint)
}
