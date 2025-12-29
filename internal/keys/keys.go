package keys

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
)

// GenerateKeyPair creates an RSA key pair.
func GenerateKeyPair(bits int) (*rsa.PrivateKey, *rsa.PublicKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, nil, err
	}
	return priv, &priv.PublicKey, nil
}

// SavePrivateKey writes private key to PEM file (PKCS1).
func SavePrivateKey(path string, priv *rsa.PrivateKey) error {
	b := x509.MarshalPKCS1PrivateKey(priv)
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: b}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0600)
}

// SavePublicKey writes public key to PEM file (PKIX).
func SavePublicKey(path string, pub *rsa.PublicKey) error {
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: b}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0644)
}

// LoadPrivateKey loads RSA private key from PEM (PKCS1 or PKCS8 supported).
func LoadPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	// Try PKCS1
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	// Try PKCS8
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if pk, ok := k.(*rsa.PrivateKey); ok {
			return pk, nil
		}
	}
	return nil, fmt.Errorf("unsupported private key format in %s", path)
}

// LoadPublicKey loads RSA public key from PEM (PKIX or PKCS1).
func LoadPublicKey(path string) (*rsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	// Try PKIX
	if i, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if pk, ok := i.(*rsa.PublicKey); ok {
			return pk, nil
		}
	}
	// Try PKCS1
	if pk1, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return pk1, nil
	}
	return nil, fmt.Errorf("unsupported public key format in %s", path)
}

// CmdGenKey is the CLI handler for 'genkey' subcommand
func CmdGenKey(args []string) {
	fs := flag.NewFlagSet("genkey", flag.ExitOnError)
	bits := fs.Int("bits", 2048, "RSA key size in bits")
	priv := fs.String("priv", "private.pem", "private key file")
	pub := fs.String("pub", "public.pem", "public key file")
	fs.Parse(args)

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
	fmt.Printf("Generated keys: %s (private), %s (public) — %d bits\n", *priv, *pub, *bits)
}
