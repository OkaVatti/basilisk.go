package main

import (
	"fmt"
	"os"

	"github.com/okavatti/basilisk/m/internal/encode"
	"github.com/okavatti/basilisk/m/internal/file"
	"github.com/okavatti/basilisk/m/internal/hash"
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
		// Generate keys: RSA, EC, Kyber (kyber512/768/1024), Dilithium (mode2/3/5)
		keys.CmdGenKey(args)

	case "encrypt":
		// Encrypt text (RSA/Kyber/EC or password-based depending on flags)
		file.CmdEncrypt(args)

	case "decrypt":
		// Decrypt hex/raw blob (RSA/Kyber/EC or password-based depending on flags)
		file.CmdDecrypt(args)

	case "encfile":
		// Encrypt file to out.file with optional encoding pipeline
		file.CmdEncFile(args)

	case "decfile":
		// Decrypt file to out.file with optional decoding pipeline
		file.CmdDecFile(args)

	case "encode":
		// Standalone encode helper (e.g. base64, gzip chains)
		encode.CmdEncode(args)

	case "decode":
		// Standalone decode helper
		encode.CmdDecode(args)

	case "hash":
		// Hashing CLI (sha2/sha3/keccak/shaKE/argon2 variants etc)
		hash.CmdHash(args)

	case "list-methods":
		// Print supported encoding/decoding methods
		encode.PrintMethods()

	case "list-algorithms":
		// Print supported encryption algorithms (human readable)
		listAlgorithms()

	case "list-hash":
		// Print supported hashing algorithms
		hash.CmdListHash(args)

	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println(`Basilisk Encryption Tool - Extended Edition

Usage:
  basilisk <command> [options] ...

Commands:
  genkey [--type rsa|ec|kyber512|kyber768|kyber1024|dilithium2|dilithium3|dilithium5] [--bits N] [--curve p256|p384|p521] [--priv private.pem] [--pub public.pem]
      Generate keypair (RSA, EC, or Post-Quantum). Kyber keys are raw binary files.

  encrypt --pub public.pem [--alg algorithm] [--encode methods] [--kdf scrypt|argon2i|argon2d|argon2id] [--kdfTime N --kdfMemory N --kdfThreads N] [--pass password] <text>
      Encrypt a string (prints hex by default). Use --pub for key-based encryption or --pass for password-based.

  decrypt --priv private.pem [--alg algorithm] [--decode methods] [--pass password] <hex-or-file>
      Decrypt hex or raw encrypted data. Use --priv for key-based decryption or --pass for password-based.

  encfile --in in.file --out out.file [--pub public.pem | --pass password] [--alg algorithm] [--encode methods] [--text]
      Encrypt a file. You can provide an encoding chain (CSV) to apply after encryption (e.g. gzip,base64).

  decfile --in in.file --out out.file [--priv private.pem | --pass password] [--decode methods] [--text]
      Decrypt a file. Apply decoding chain before decryption if necessary.

  encode --methods methods [--file] [--in input] [--out out]
  decode --methods methods [--file] [--in input] [--out out]
      Standalone encode/decode utility. ` + "`methods`" + ` is a comma-separated list (e.g. gzip,base64).

  hash --alg algorithm [--file] --in input [--len N]
      Hash data using specified algorithm. Supported algorithms include SHA2/SHA3/Keccak/Shake/Argon2 variants.

  list-methods
      Print supported encoding/decoding methods.

  list-algorithms
      Print supported encryption algorithms.

  list-hash
      Print supported hash algorithms.

Notes:
  - For Kyber/Dilithium keys the program reads/writes the raw binary blobs produced by the key generators.
  - When using password-based encryption include the KDF choice (--kdf) and optional Argon2 params (--kdfTime, --kdfMemory, --kdfThreads).
  - Encoding/decoding pipelines are applied in the order they are listed; decoding applies them in reverse.

Examples:
  # Generate RSA keys
  basilisk genkey --type rsa --bits 4096 --priv my.key --pub my.pub

  # Generate EC keys
  basilisk genkey --type ec --curve p384 --priv ec.key --pub ec.pub

  # Generate Kyber keys (post-quantum)
  basilisk genkey --type kyber512 --priv kyber512.priv --pub kyber512.pub
  basilisk genkey --type kyber768 --priv kyber768.priv --pub kyber768.pub
  basilisk genkey --type kyber1024 --priv kyber1024.priv --pub kyber1024.pub

  # Generate Dilithium signing keys
  basilisk genkey --type dilithium3 --priv dil3.priv --pub dil3.pub

  # Encrypt with Kyber (public key)
  basilisk encrypt --pub kyber768.pub --alg kyber768 "secret message"

  # Encrypt with AES-256-GCM (password + Argon2id)
  basilisk encrypt --pass "s3cr3t" --alg chacha20-poly1305 --kdf argon2id --kdfTime 2 --kdfMemory 65536 "secret"

  # Encrypt a file and then gzip+base64 encode the result
  basilisk encfile --in data.txt --out data.enc --pub my.pub --alg aes256-gcm --encode "gzip,base64"

  # Hash a file with sha3-512
  basilisk hash --alg sha3-512 --file --in document.pdf
  `)
}

func listAlgorithms() {
	fmt.Println("Supported Encryption Algorithms:")

	fmt.Println("\nStandard Symmetric (AES / ChaCha / Blowfish / Twofish):")
	fmt.Println("  aes-gcm, aes128-gcm, aes192-gcm, aes256-gcm")
	fmt.Println("  chacha20-poly1305, xchacha20-poly1305")
	fmt.Println("  blowfish-cbc-hmac")
	fmt.Println("  twofish-gcm, twofish-cbc-hmac")

	fmt.Println("\nCustom Serpent-Enhanced / Hybrid:")
	fmt.Println("  snakefish         - Blowfish + Serpent S-boxes")
	fmt.Println("  aeserpent         - AES-GCM + Serpent transformation")
	fmt.Println("  ec2s              - Elliptic Curve + Serpent + AES")
	fmt.Println("  basilisk          - Full custom: EC + double-Serpent + ChaCha20")
	fmt.Println("  ecies             - Standard Elliptic Curve Integrated Encryption")
	fmt.Println("  ecies-serpent     - ECIES + Serpent post-processing")

	fmt.Println("\nPost-Quantum (KEM / Signatures):")
	fmt.Println("  kyber512, kyber768, kyber1024   - Kyber KEM variants (for hybrid KEM+AEAD workflows)")
	fmt.Println("  dilithium2, dilithium3, dilithium5 - Dilithium signature schemes (sign/verify)")

	fmt.Println("\nKey Derivation Functions:")
	fmt.Println("  scrypt (default)")
	fmt.Println("  argon2i, argon2d, argon2id")
	fmt.Println("\nHash Functions:")
	fmt.Println("  sha256, sha512")
	fmt.Println("  sha3-256, sha3-512")
	fmt.Println("  keccak256, keccak512")
	fmt.Println("  shake128, shake256 (extendable output)")
}
