package file

import (
	"crypto/rsa"
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	"github.com/okavatti/basilisk/m/internal/encode"
	"github.com/okavatti/basilisk/m/internal/encrypto"
	"github.com/okavatti/basilisk/m/internal/keys"
)

// CmdEncrypt encrypts an inline string; supports --pass with KDF choice and Argon2 params
func CmdEncrypt(args []string) {
	fs := flag.NewFlagSet("encrypt", flag.ExitOnError)
	pub := fs.String("pub", "", "public key PEM file (required unless --pass used)")
	encSpec := fs.String("encode", "", "comma-separated encode methods to apply before encryption")
	utf16le := fs.Bool("utf16le", false, "treat input text as UTF-16LE")
	utf16be := fs.Bool("utf16be", false, "treat input text as UTF-16BE")
	rot := fs.Int("n", 13, "rotation amount for rotN")
	alg := fs.String("alg", encrypto.AlgAESGCM, "symmetric algorithm: aes-gcm|chacha20-poly1305|blowfish-cbc-hmac")
	pass := fs.String("pass", "", "password string -> use password-mode encryption")
	kdf := fs.String("kdf", encrypto.KDFScrypt, "kdf: scrypt|argon2i|argon2d|argon2id")
	// argon2 tunables
	kdfTime := fs.Uint("kdfTime", uint(encrypto.DefaultArgonTime), "Argon2 time parameter")
	kdfMemory := fs.Uint("kdfMemory", uint(encrypto.DefaultArgonMemory), "Argon2 memory parameter (KiB)")
	kdfThreads := fs.Uint("kdfThreads", uint(encrypto.DefaultArgonThreads), "Argon2 threads")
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

	// password-mode encryption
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

	// otherwise hybrid RSA encrypt
	if *pub == "" {
		fmt.Fprintln(os.Stderr, "missing --pub (or provide --pass for password-mode)")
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
	fmt.Println(hex.EncodeToString(blob))
}

// CmdDecrypt decrypts inline blob; supports password-mode decryption by providing --pass
func CmdDecrypt(args []string) {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	priv := fs.String("priv", "", "private key PEM file (required for RSA-wrapped blobs)")
	decSpec := fs.String("decode", "", "comma-separated decode methods to apply after decryption")
	utf16le := fs.Bool("utf16le", false, "treat output as UTF-16LE")
	utf16be := fs.Bool("utf16be", false, "treat output as UTF-16BE")
	rot := fs.Int("n", 13, "rotation amount for rotN")
	pass := fs.String("pass", "", "password string to decrypt password-mode blob")
	fs.Parse(args)

	rest := fs.Args()
	if len(rest) < 1 {
		fmt.Fprintln(os.Stderr, "missing encrypted input (hex or raw)")
		fs.Usage()
		os.Exit(2)
	}
	in := rest[0]
	encBytes, err := hex.DecodeString(in)
	if err != nil {
		encBytes = []byte(in)
	}

	var privRSA *rsa.PrivateKey
	if *priv != "" {
		privRSA, err = keys.LoadPrivateKey(*priv)
		if err != nil {
			fmt.Fprintln(os.Stderr, "load private key:", err)
			os.Exit(1)
		}
	}

	plain, err := encrypto.DecryptBlob(encBytes, privRSA, *pass)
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
