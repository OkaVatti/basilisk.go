package file

import (
	"crypto/rsa"
	"flag"
	"fmt"
	"os"

	"github.com/okavatti/basilisk/m/internal/encode"
	"github.com/okavatti/basilisk/m/internal/encrypto"
	"github.com/okavatti/basilisk/m/internal/keys"
)

// CmdEncFile encrypts input file to output file using public key or password.
func CmdEncFile(args []string) {
	fs := flag.NewFlagSet("encfile", flag.ExitOnError)

	in := fs.String("in", "", "input file (required)")
	out := fs.String("out", "", "output file (required)")
	pub := fs.String("pub", "", "public key PEM file (required unless --pass provided)")
	encSpec := fs.String("encode", "", "comma-separated encode methods")
	textFlag := fs.Bool("text", false, "enable text-aware encodings (rot/l33t/utf)")
	utf16le := fs.Bool("utf16le", false, "treat input as UTF-16LE")
	utf16be := fs.Bool("utf16be", false, "treat input as UTF-16BE")
	rot := fs.Int("n", 13, "rotation amount for rotN")

	alg := fs.String("alg", encrypto.AlgAESGCM,
		"algorithm: aes-gcm|chacha20-poly1305|blowfish-cbc-hmac")
	pass := fs.String("pass", "", "password for password-mode encryption")

	// password KDF
	kdf := fs.String("kdf", encrypto.KDFScrypt, "kdf: scrypt|argon2i|argon2d|argon2id")

	fs.Parse(args)

	if *in == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "missing required flags --in --out")
		fs.Usage()
		os.Exit(2)
	}

	data, err := os.ReadFile(*in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read input:", err)
		os.Exit(1)
	}

	// text encoding mode
	te := encode.TUTF8
	if *utf16le {
		te = encode.TUTF16LE
	}
	if *utf16be {
		te = encode.TUTF16BE
	}

	// apply encoding chain
	if *encSpec != "" {
		methods := encode.SplitMethods(*encSpec)

		if !*textFlag {
			for _, m := range methods {
				if encode.IsTextOnlyMethod(m) {
					fmt.Fprintf(os.Stderr,
						"error: encode method %q requires --text\n", m)
					os.Exit(2)
				}
			}
		}

		data, err = encode.ApplyEncodeChain(methods, data, te, *rot)
		if err != nil {
			fmt.Fprintln(os.Stderr, "encode chain:", err)
			os.Exit(1)
		}
	}

	// password-mode encryption
	if *pass != "" {
		blob, err := encrypto.EncryptWithPassword(
			data,
			*pass,
			*alg,
			*kdf,
			nil, // default Argon params handled internally
		)
		if err != nil {
			fmt.Fprintln(os.Stderr, "encrypt (password):", err)
			os.Exit(1)
		}

		if err := os.WriteFile(*out, blob, 0644); err != nil {
			fmt.Fprintln(os.Stderr, "write output:", err)
			os.Exit(1)
		}
		fmt.Println("OK")
		return
	}

	// hybrid RSA encryption
	if *pub == "" {
		fmt.Fprintln(os.Stderr, "missing --pub (or provide --pass)")
		fs.Usage()
		os.Exit(2)
	}

	pubKey, err := keys.LoadPublicKey(*pub)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load public key:", err)
		os.Exit(1)
	}

	blob, err := encrypto.EncryptHybrid(data, pubKey, *alg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "encrypt (hybrid):", err)
		os.Exit(1)
	}

	if err := os.WriteFile(*out, blob, 0644); err != nil {
		fmt.Fprintln(os.Stderr, "write output:", err)
		os.Exit(1)
	}

	fmt.Println("OK")
}

// CmdDecFile decrypts input file using private key or password.
func CmdDecFile(args []string) {
	fs := flag.NewFlagSet("decfile", flag.ExitOnError)

	in := fs.String("in", "", "input file (required)")
	out := fs.String("out", "", "output file (required)")
	priv := fs.String("priv", "", "private key PEM file")
	decSpec := fs.String("decode", "", "comma-separated decode methods")
	textFlag := fs.Bool("text", false, "enable text-aware decodings")
	utf16le := fs.Bool("utf16le", false, "output UTF-16LE")
	utf16be := fs.Bool("utf16be", false, "output UTF-16BE")
	rot := fs.Int("n", 13, "rotation amount for rotN")
	pass := fs.String("pass", "", "password for password-mode blob")

	fs.Parse(args)

	if *in == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "missing required flags --in --out")
		fs.Usage()
		os.Exit(2)
	}

	blob, err := os.ReadFile(*in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read input:", err)
		os.Exit(1)
	}

	var privKey *rsa.PrivateKey
	if *priv != "" {
		privKey, err = keys.LoadPrivateKey(*priv)
		if err != nil {
			fmt.Fprintln(os.Stderr, "load private key:", err)
			os.Exit(1)
		}
	}

	plain, err := encrypto.DecryptBlob(blob, privKey, *pass)
	if err != nil {
		fmt.Fprintln(os.Stderr, "decrypt:", err)
		os.Exit(1)
	}

	te := encode.TUTF8
	if *utf16le {
		te = encode.TUTF16LE
	}
	if *utf16be {
		te = encode.TUTF16BE
	}

	outData := plain
	if *decSpec != "" {
		methods := encode.SplitMethods(*decSpec)

		if !*textFlag {
			for _, m := range methods {
				if encode.IsTextOnlyMethod(m) {
					fmt.Fprintf(os.Stderr,
						"error: decode method %q requires --text\n", m)
					os.Exit(2)
				}
			}
		}

		outData, err = encode.ApplyDecodeChain(methods, plain, te, *rot)
		if err != nil {
			fmt.Fprintln(os.Stderr, "decode chain:", err)
			os.Exit(1)
		}
	}

	if err := os.WriteFile(*out, outData, 0644); err != nil {
		fmt.Fprintln(os.Stderr, "write output:", err)
		os.Exit(1)
	}

	fmt.Println("OK")
}
