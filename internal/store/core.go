package store

import (
	"encoding/base32"

	"github.com/ipfs/go-cid"
)

// Keyed by the full CID rather than Kubo's multihash-only keys, so a block can never be found
// under another codec. Unpadded upper-case base32 is a safe file name everywhere.
func blockKey(c cid.Cid) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(c.Bytes())
}

// shard spreads files over folders by the two characters before the last, as flatfs does: the
// leading characters are the same CID prefix for every block.
func shard(key string) string {
	return key[len(key)-3 : len(key)-1]
}
