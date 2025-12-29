package main

import (
	"fmt"
	"os"

	"github.com/okavatti/basilisk/m/internal/encode"
	"github.com/okavatti/basilisk/m/internal/file"
	"github.com/okavatti/basilisk/m/internal/keys"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "genkey":
		keys.CmdGenKey(args)
	case "encrypt":
		file.CmdEncrypt(args)
	case "decrypt":
		file.CmdDecrypt(args)
	case "encfile":
		file.CmdEncFile(args)
	case "decfile":
		file.CmdDecFile(args)
	case "encode":
		encode.CmdEncode(args)
	case "decode":
		encode.CmdDecode(args)
	case "list-methods":
		encode.PrintMethods()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println(`Usage:
  genkey [--bits N] [--priv private.pem] [--pub public.pem]
      Generate RSA keypair (default bits=2048)

  encrypt --pub public.pem [--encode methods] <text>
      Encrypt a string (optionally pre-encode). Output hex.

  decrypt --priv private.pem [--decode methods] <hex-or-binary>
      Decrypt hex or raw encrypted data (then optionally post-decode).

  encfile --in in.file --out out.file --pub public.pem [--encode methods] [--text]
      Encrypt a file. If --text, text-aware encodings (rot/l33t/utf) apply.

  decfile --in in.file --out out.file --priv private.pem [--decode methods] [--text]
      Decrypt a file. If --text, text-aware decodings apply.

  encode --methods methods [--file] [--in input] [--out out] [--utf16le|--utf16be] [-n rot]
  decode --methods methods [--file] [--in input] [--out out] [--utf16le|--utf16be] [-n rot]
      Standalone encode/decode utility. Methods are comma-separated and applied in order.

  list-methods
      Print supported encoding/decoding methods.

Notes:
  - Methods chain: e.g. "base64,l33t" (encode applies left-to-right, decode reverses).
  - Text encodings support UTF-8 (default), --utf16le, --utf16be.
  `)
}
