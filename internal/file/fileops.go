package file

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	"github.com/okavatti/basilisk/m/internal/encode"
	"github.com/okavatti/basilisk/m/internal/encrypto"
	"github.com/okavatti/basilisk/m/internal/keys"
)

func CmdEncrypt(args []string) {
	fs := flag.NewFlagSet("encrypt", flag.ExitOnError)
	pub := fs.String("pub", "", "public key PEM file")
	encSpec := fs.String("encode", "", "comma-separated encode methods")
	utf16le := fs.Bool("utf16le", false, "treat input as UTF-16LE")
	utf16be := fs.Bool("utf16be", false, "treat input as UTF-16BE")
	rot := fs.Int("n", 13, "rotation amount for rotN")
	alg := fs.String("alg", encrypto.AlgAESGCM, "encryption algorithm")
	pass := fs.String("pass", "", "password for password-mode")
	kdf := fs.String("kdf", encrypto.KDFScrypt, "kdf: scrypt|argon2i|argon2d|argon2id")
	kdfTime := fs.Uint("kdfTime", uint(encrypto.DefaultArgonTime), "Argon2 time")
	kdfMemory := fs.Uint("kdfMemory", uint(encrypto.DefaultArgonMemory), "Argon2 memory (KiB)")
	kdfThreads := fs.Uint("kdfThreads", uint(encrypto.DefaultArgonThreads), "Argon2 threads")
	keyType := fs.String("keytype", "rsa", "key type: rsa|ec|kyber")
	fs.Parse(args)

	rest := fs.Args()
	if len(rest) < 1 {
		fmt.Fprintln(os.Stderr, "missing text to encrypt")
		fs.Usage()
		os.Exit(2)
	}
	text := rest[0]

	data := []byte(text)
	te := encode.TUTF8
	if *utf16le {
		te = encode.TUTF16LE
	}
	if *utf16be {
		te = encode.TUTF16BE
	}
	var err error
	if *encSpec != "" {
		data, err = encode.ApplyEncodeChain(encode.SplitMethods(*encSpec), data, te, *rot)
		if err != nil {
			fmt.Fprintln(os.Stderr, "encode chain error:", err)
			os.Exit(1)
		}
	}

	// Password-mode encryption
	if *pass != "" {
		var aparams *encrypto.ArgonParams
		if *kdf != encrypto.KDFScrypt {
			aparams = &encrypto.ArgonParams{
				Time:    uint32(*kdfTime),
				Memory:  uint32(*kdfMemory),
				Threads: uint8(*kdfThreads),
			}
		}
		blob, err := encrypto.EncryptWithPassword(data, *pass, *alg, *kdf, aparams)
		if err != nil {
			fmt.Fprintln(os.Stderr, "encrypt (password):", err)
			os.Exit(1)
		}
		fmt.Println(hex.EncodeToString(blob))
		return
	}

	// Public key encryption
	if *pub == "" {
		fmt.Fprintln(os.Stderr, "missing --pub (or provide --pass)")
		fs.Usage()
		os.Exit(2)
	}

	var blob []byte
	switch *keyType {
	case "rsa":
		pubKey, err := keys.LoadPublicKey(*pub)
		if err != nil {
			fmt.Fprintln(os.Stderr, "load public key:", err)
			os.Exit(1)
		}
		blob, err = encrypto.EncryptHybrid(data, pubKey, *alg)
		if err != nil {
			fmt.Fprintln(os.Stderr, "encrypt (RSA hybrid):", err)
			os.Exit(1)
		}

	case "ec":
		ecPubKey, err := keys.LoadECPublicKey(*pub)
		if err != nil {
			fmt.Fprintln(os.Stderr, "load EC public key:", err)
			os.Exit(1)
		}
		blob, err = encrypto.EncryptEC(data, ecPubKey, *alg)
		if err != nil {
			fmt.Fprintln(os.Stderr, "encrypt (EC):", err)
			os.Exit(1)
		}

	case "kyber", "kyber768":
		kyberPub, err := os.ReadFile(*pub)
		if err != nil {
			fmt.Fprintln(os.Stderr, "load Kyber public key:", err)
			os.Exit(1)
		}
		blob, err = encrypto.EncryptKyber768(data, kyberPub)
		if err != nil {
			fmt.Fprintln(os.Stderr, "encrypt (Kyber):", err)
			os.Exit(1)
		}

	default:
		fmt.Fprintf(os.Stderr, "unknown key type: %s\n", *keyType)
		os.Exit(2)
	}

	fmt.Println(hex.EncodeToString(blob))
}

func CmdDecrypt(args []string) {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	priv := fs.String("priv", "", "private key PEM file")
	decSpec := fs.String("decode", "", "comma-separated decode methods")
	utf16le := fs.Bool("utf16le", false, "treat output as UTF-16LE")
	utf16be := fs.Bool("utf16be", false, "treat output as UTF-16BE")
	rot := fs.Int("n", 13, "rotation amount for rotN")
	pass := fs.String("pass", "", "password for password-mode blob")
	keyType := fs.String("keytype", "rsa", "key type: rsa|ec|kyber")
	alg := fs.String("alg", "", "algorithm (required for EC)")
	fs.Parse(args)

	rest := fs.Args()
	if len(rest) < 1 {
		fmt.Fprintln(os.Stderr, "missing encrypted input")
		fs.Usage()
		os.Exit(2)
	}
	in := rest[0]
	encBytes, err := hex.DecodeString(in)
	if err != nil {
		encBytes = []byte(in)
	}

	var plain []byte

	// Password-mode decryption
	if *pass != "" {
		plain, err = encrypto.DecryptWithPassword(encBytes, *pass)
		if err != nil {
			fmt.Fprintln(os.Stderr, "decrypt (password):", err)
			os.Exit(1)
		}
	} else {
		// Key-based decryption
		if *priv == "" {
			fmt.Fprintln(os.Stderr, "missing --priv (or provide --pass)")
			fs.Usage()
			os.Exit(2)
		}

		switch *keyType {
		case "rsa":
			var privRSA *rsa.PrivateKey
			privRSA, err = keys.LoadPrivateKey(*priv)
			if err != nil {
				fmt.Fprintln(os.Stderr, "load private key:", err)
				os.Exit(1)
			}
			plain, err = encrypto.DecryptBlob(encBytes, privRSA, "")
			if err != nil {
				fmt.Fprintln(os.Stderr, "decrypt (RSA):", err)
				os.Exit(1)
			}

		case "ec":
			if *alg == "" {
				fmt.Fprintln(os.Stderr, "EC decryption requires --alg")
				os.Exit(2)
			}
			var ecPrivKey *ecdsa.PrivateKey
			ecPrivKey, err = keys.LoadECPrivateKey(*priv)
			if err != nil {
				fmt.Fprintln(os.Stderr, "load EC private key:", err)
				os.Exit(1)
			}
			plain, err = encrypto.DecryptEC(encBytes, ecPrivKey, *alg)
			if err != nil {
				fmt.Fprintln(os.Stderr, "decrypt (EC):", err)
				os.Exit(1)
			}

		case "kyber", "kyber768":
			kyberPriv, err := os.ReadFile(*priv)
			if err != nil {
				fmt.Fprintln(os.Stderr, "load Kyber private key:", err)
				os.Exit(1)
			}
			plain, err = encrypto.DecryptKyber768(encBytes, kyberPriv)
			if err != nil {
				fmt.Fprintln(os.Stderr, "decrypt (Kyber):", err)
				os.Exit(1)
			}

		default:
			fmt.Fprintf(os.Stderr, "unknown key type: %s\n", *keyType)
			os.Exit(2)
		}
	}

	te := encode.TUTF8
	if *utf16le {
		te = encode.TUTF16LE
	}
	if *utf16be {
		te = encode.TUTF16BE
	}
	out := plain
	if *decSpec != "" {
		out, err = encode.ApplyDecodeChain(encode.SplitMethods(*decSpec), plain, te, *rot)
		if err != nil {
			fmt.Fprintln(os.Stderr, "decode chain error:", err)
			os.Exit(1)
		}
	}
	fmt.Print(string(out))
}
