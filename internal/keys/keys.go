package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"

	"github.com/okavatti/basilisk/m/internal/encrypto"
)

// GenerateKeyPair creates an RSA key pair
func GenerateKeyPair(bits int) (*rsa.PrivateKey, *rsa.PublicKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, nil, err
	}
	return priv, &priv.PublicKey, nil
}

// GenerateECKeyPair creates an ECDSA key pair
func GenerateECKeyPair(curve string) (*ecdsa.PrivateKey, *ecdsa.PublicKey, error) {
	var c elliptic.Curve
	switch curve {
	case "p256", "P-256":
		c = elliptic.P256()
	case "p384", "P-384":
		c = elliptic.P384()
	case "p521", "P-521":
		c = elliptic.P521()
	default:
		return nil, nil, fmt.Errorf("unsupported curve: %s", curve)
	}

	priv, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, &priv.PublicKey, nil
}

// SavePrivateKey writes RSA private key to PEM file
func SavePrivateKey(path string, priv *rsa.PrivateKey) error {
	b := x509.MarshalPKCS1PrivateKey(priv)
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: b}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0600)
}

// SavePublicKey writes RSA public key to PEM file
func SavePublicKey(path string, pub *rsa.PublicKey) error {
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: b}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0644)
}

// SaveECPrivateKey writes EC private key to PEM file
func SaveECPrivateKey(path string, priv *ecdsa.PrivateKey) error {
	b, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	block := &pem.Block{Type: "EC PRIVATE KEY", Bytes: b}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0600)
}

// SaveECPublicKey writes EC public key to PEM file
func SaveECPublicKey(path string, pub *ecdsa.PublicKey) error {
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	block := &pem.Block{Type: "EC PUBLIC KEY", Bytes: b}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0644)
}

// LoadPrivateKey loads RSA private key from PEM
func LoadPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if pk, ok := k.(*rsa.PrivateKey); ok {
			return pk, nil
		}
	}
	return nil, fmt.Errorf("unsupported private key format in %s", path)
}

// LoadPublicKey loads RSA public key from PEM
func LoadPublicKey(path string) (*rsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	if i, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if pk, ok := i.(*rsa.PublicKey); ok {
			return pk, nil
		}
	}
	if pk1, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return pk1, nil
	}
	return nil, fmt.Errorf("unsupported public key format in %s", path)
}

// LoadECPrivateKey loads EC private key from PEM
func LoadECPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if pk, ok := k.(*ecdsa.PrivateKey); ok {
			return pk, nil
		}
	}
	return nil, fmt.Errorf("unsupported EC private key format in %s", path)
}

// LoadECPublicKey loads EC public key from PEM
func LoadECPublicKey(path string) (*ecdsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	if i, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if pk, ok := i.(*ecdsa.PublicKey); ok {
			return pk, nil
		}
	}
	return nil, fmt.Errorf("unsupported EC public key format in %s", path)
}

// CmdGenKey is the CLI handler for 'genkey' subcommand
func CmdGenKey(args []string) {
	fs := flag.NewFlagSet("genkey", flag.ExitOnError)
	keyType := fs.String("type", "rsa", "key type: rsa|ec|kyber|kyber512|kyber768|kyber1024|dilithium|dilithium2|dilithium3|dilithium5")
	bits := fs.Int("bits", 2048, "RSA key size in bits")
	curve := fs.String("curve", "p256", "EC curve: p256|p384|p521")
	priv := fs.String("priv", "private.pem", "private key file")
	pub := fs.String("pub", "public.pem", "public key file")
	fs.Parse(args)

	switch *keyType {
	case "rsa":
		if *bits < 1024 {
			fmt.Fprintln(os.Stderr, "bits must be >= 1024")
			os.Exit(2)
		}
		privKey, pubKey, err := GenerateKeyPair(*bits)
		if err != nil {
			fmt.Fprintln(os.Stderr, "generate key error:", err)
			os.Exit(1)
		}
		if err := SavePrivateKey(*priv, privKey); err != nil {
			fmt.Fprintln(os.Stderr, "save private key error:", err)
			os.Exit(1)
		}
		if err := SavePublicKey(*pub, pubKey); err != nil {
			fmt.Fprintln(os.Stderr, "save public key error:", err)
			os.Exit(1)
		}
		fmt.Printf("Generated RSA keys: %s (private), %s (public) — %d bits\n", *priv, *pub, *bits)

	case "ec":
		privKey, pubKey, err := GenerateECKeyPair(*curve)
		if err != nil {
			fmt.Fprintln(os.Stderr, "generate EC key error:", err)
			os.Exit(1)
		}
		if err := SaveECPrivateKey(*priv, privKey); err != nil {
			fmt.Fprintln(os.Stderr, "save EC private key error:", err)
			os.Exit(1)
		}
		if err := SaveECPublicKey(*pub, pubKey); err != nil {
			fmt.Fprintln(os.Stderr, "save EC public key error:", err)
			os.Exit(1)
		}
		fmt.Printf("Generated EC keys: %s (private), %s (public) — %s curve\n", *priv, *pub, *curve)

	case "kyber", "kyber768":
		pubKey, privKey, err := encrypto.GenerateKyberKeyPair("kyber768")
		if err != nil {
			fmt.Fprintln(os.Stderr, "generate Kyber key error:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*priv, privKey, 0600); err != nil {
			fmt.Fprintln(os.Stderr, "save Kyber private key error:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*pub, pubKey, 0644); err != nil {
			fmt.Fprintln(os.Stderr, "save Kyber public key error:", err)
			os.Exit(1)
		}
		fmt.Printf("Generated Kyber768 keys: %s (private), %s (public)\n", *priv, *pub)

	case "kyber512":
		pubKey, privKey, err := encrypto.GenerateKyberKeyPair("kyber512")
		if err != nil {
			fmt.Fprintln(os.Stderr, "generate Kyber512 key error:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*priv, privKey, 0600); err != nil {
			fmt.Fprintln(os.Stderr, "save Kyber512 private key error:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*pub, pubKey, 0644); err != nil {
			fmt.Fprintln(os.Stderr, "save Kyber512 public key error:", err)
			os.Exit(1)
		}
		fmt.Printf("Generated Kyber512 keys: %s (private), %s (public)\n", *priv, *pub)

	case "kyber1024":
		pubKey, privKey, err := encrypto.GenerateKyberKeyPair("kyber1024")
		if err != nil {
			fmt.Fprintln(os.Stderr, "generate Kyber1024 key error:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*priv, privKey, 0600); err != nil {
			fmt.Fprintln(os.Stderr, "save Kyber1024 private key error:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*pub, pubKey, 0644); err != nil {
			fmt.Fprintln(os.Stderr, "save Kyber1024 public key error:", err)
			os.Exit(1)
		}
		fmt.Printf("Generated Kyber1024 keys: %s (private), %s (public)\n", *priv, *pub)

	case "dilithium", "dilithium3":
		pubKey, privKey, err := encrypto.GenerateDilithiumKeyPair("dilithium3")
		if err != nil {
			fmt.Fprintln(os.Stderr, "generate Dilithium key error:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*priv, privKey, 0600); err != nil {
			fmt.Fprintln(os.Stderr, "save Dilithium private key error:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*pub, pubKey, 0644); err != nil {
			fmt.Fprintln(os.Stderr, "save Dilithium public key error:", err)
			os.Exit(1)
		}
		fmt.Printf("Generated Dilithium3 keys: %s (private), %s (public)\n", *priv, *pub)

	case "dilithium2":
		pubKey, privKey, err := encrypto.GenerateDilithiumKeyPair("dilithium2")
		if err != nil {
			fmt.Fprintln(os.Stderr, "generate Dilithium2 key error:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*priv, privKey, 0600); err != nil {
			fmt.Fprintln(os.Stderr, "save Dilithium2 private key error:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*pub, pubKey, 0644); err != nil {
			fmt.Fprintln(os.Stderr, "save Dilithium2 public key error:", err)
			os.Exit(1)
		}
		fmt.Printf("Generated Dilithium2 keys: %s (private), %s (public)\n", *priv, *pub)

	case "dilithium5":
		pubKey, privKey, err := encrypto.GenerateDilithiumKeyPair("dilithium5")
		if err != nil {
			fmt.Fprintln(os.Stderr, "generate Dilithium5 key error:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*priv, privKey, 0600); err != nil {
			fmt.Fprintln(os.Stderr, "save Dilithium5 private key error:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*pub, pubKey, 0644); err != nil {
			fmt.Fprintln(os.Stderr, "save Dilithium5 public key error:", err)
			os.Exit(1)
		}
		fmt.Printf("Generated Dilithium5 keys: %s (private), %s (public)\n", *priv, *pub)

	default:
		fmt.Fprintf(os.Stderr, "unknown key type: %s\n", *keyType)
		os.Exit(2)
	}
}
