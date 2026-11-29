package seal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/ipfs/go-cid"
)

var ErrCorruptHead = errors.New("corrupt head file")

const headFileVersion = 1

// HeadRef is what the head file records: the newest committed batch, or Seq -1 for a chain that
// `cairn init` created but nothing has been sealed into yet.
type HeadRef struct {
	Seq int64
	CID cid.Cid
}

func (r HeadRef) Empty() bool { return r.Seq == -1 }

type headJSON struct {
	V   int     `json:"v"`
	Seq *int64  `json:"seq"`
	CID *string `json:"cid,omitempty"`
}

func FormatHead(ref HeadRef) ([]byte, error) {
	if err := checkHeadRef(ref); err != nil {
		return nil, err
	}
	h := headJSON{V: headFileVersion, Seq: &ref.Seq}
	if !ref.Empty() {
		s := ref.CID.String()
		h.CID = &s
	}
	data, err := json.Marshal(h)
	if err != nil {
		return nil, fmt.Errorf("format head: %w", err)
	}
	return append(data, '\n'), nil
}

func ParseHead(data []byte) (HeadRef, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var h headJSON
	if err := dec.Decode(&h); err != nil {
		return HeadRef{}, fmt.Errorf("%w: %w", ErrCorruptHead, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return HeadRef{}, fmt.Errorf("%w: trailing data", ErrCorruptHead)
	}
	if h.V != headFileVersion {
		return HeadRef{}, fmt.Errorf("%w: version %d", ErrCorruptHead, h.V)
	}
	if h.Seq == nil {
		return HeadRef{}, fmt.Errorf("%w: no seq", ErrCorruptHead)
	}
	ref := HeadRef{Seq: *h.Seq}
	if h.CID != nil {
		c, err := cid.Decode(*h.CID)
		if err != nil {
			return HeadRef{}, fmt.Errorf("%w: %w", ErrCorruptHead, err)
		}
		ref.CID = c
	}
	if err := checkHeadRef(ref); err != nil {
		return HeadRef{}, err
	}
	return ref, nil
}

func checkHeadRef(ref HeadRef) error {
	switch {
	case ref.Seq < -1:
		return fmt.Errorf("%w: seq %d", ErrCorruptHead, ref.Seq)
	case ref.Empty() && ref.CID.Defined():
		return fmt.Errorf("%w: empty chain with a cid", ErrCorruptHead)
	case !ref.Empty() && !ref.CID.Defined():
		return fmt.Errorf("%w: seq %d without a cid", ErrCorruptHead, ref.Seq)
	case ref.CID.Defined() && !sameCIDPrefix(ref.CID.Prefix(), cidPrefix):
		return fmt.Errorf("%w: cid %s is not a dag-json sha2-256 CIDv1", ErrCorruptHead, ref.CID)
	}
	return nil
}

func sameCIDPrefix(a, b cid.Prefix) bool {
	return a.Version == b.Version && a.Codec == b.Codec && a.MhType == b.MhType
}
