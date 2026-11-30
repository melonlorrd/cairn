// Command genkey writes a node key with nodekey.Create and prints its raw public key in hex, so
// checks.key-interop can prove openssl reads the same key from the file.
package main

import (
	"encoding/hex"
	"fmt"
	"os"

	"melonlorrd/cairn/internal/nodekey"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: genkey <dir>")
		os.Exit(2)
	}
	k, err := nodekey.Create(os.Args[1])
	if err == nil {
		var pub []byte
		if pub, err = k.GetPublic().Raw(); err == nil {
			fmt.Println(hex.EncodeToString(pub))
			return
		}
	}
	fmt.Fprintln(os.Stderr, "genkey:", err)
	os.Exit(1)
}
