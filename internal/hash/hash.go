package hash

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	"github.com/okavatti/basilisk/m/internal/encrypto"
)

func CmdHash(args []string) {
	fs := flag.NewFlagSet("hash", flag.ExitOnError)
	alg := fs.String("alg", "sha256", "hash algorithm: sha256|sha512|sha3-256|sha3-512|keccak256|keccak512|shake128|shake256")
	in := fs.String("in", "", "input string or filename")
	isFile := fs.Bool("file", false, "treat --in as filename")
	outputLen := fs.Int("len", 32, "output length for SHAKE algorithms")
	fs.Parse(args)
	if *in == "" {
		fmt.Fprintln(os.Stderr, "input required (--in)")
		fs.Usage()
		os.Exit(2)
	}
	var data []byte
	var err error
	if *isFile {
		data, err = os.ReadFile(*in)
		if err != nil {
			fmt.Fprintln(os.Stderr, "read file:", err)
			os.Exit(1)
		}
	} else {
		data = []byte(*in)
	}
	var hash []byte
	switch *alg {
	case "sha256", "sha2-256":
		hash = encrypto.SHA256(data)
	case "sha512", "sha2-512":
		hash = encrypto.SHA512(data)
	case "sha3-256":
		hash = encrypto.SHA3_256(data)
	case "sha3-512":
		hash = encrypto.SHA3_512(data)
	case "keccak256":
		hash = encrypto.Keccak256(data)
	case "keccak512":
		hash = encrypto.Keccak512(data)
	case "shake128":
		hash = encrypto.SHAKE128(data, *outputLen)
	case "shake256":
		hash = encrypto.SHAKE256(data, *outputLen)
	default:
		fmt.Fprintf(os.Stderr, "unknown hash algorithm: %s\n", *alg)
		os.Exit(2)
	}

	fmt.Println(hex.EncodeToString(hash))

}

func CmdListHash(args []string) {
	fmt.Println("Supported hash algorithms:")
	fmt.Println("  SHA-2 family: sha256, sha512")
	fmt.Println("  SHA-3 family: sha3-256, sha3-512")
	fmt.Println("  Keccak: keccak256, keccak512")
	fmt.Println("  SHAKE (extendable output): shake128, shake256")
	fmt.Println("")
	fmt.Println("Use --len N with SHAKE to specify output length")
}
