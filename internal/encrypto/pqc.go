package encrypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	// Kyber variants (KEM)
	"github.com/cloudflare/circl/kem/kyber/kyber1024"
	"github.com/cloudflare/circl/kem/kyber/kyber512"
	"github.com/cloudflare/circl/kem/kyber/kyber768"

	// Dilithium variants (signatures) + sign scheme
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/dilithium/mode2"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/cloudflare/circl/sign/dilithium/mode5"
)

// ---------------- Kyber (KEM) helpers ----------------

// GenerateKyberKeyPair generates a Kyber keypair for the requested variant.
//
// variant: "kyber512" | "kyber768" | "kyber1024"
func GenerateKyberKeyPair(variant string) (pubKey, privKey []byte, err error) {
	switch variant {
	case "kyber512":
		pub, priv, err := kyber512.GenerateKeyPair(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		pb, err := pub.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		sb, err := priv.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		return pb, sb, nil

	case "kyber768":
		pub, priv, err := kyber768.GenerateKeyPair(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		pb, err := pub.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		sb, err := priv.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		return pb, sb, nil

	case "kyber1024":
		pub, priv, err := kyber1024.GenerateKeyPair(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		pb, err := pub.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		sb, err := priv.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		return pb, sb, nil

	default:
		return nil, nil, fmt.Errorf("unsupported kyber variant: %s", variant)
	}
}

// EncryptKyber performs KEM-based encryption (encapsulate shared key, then AES-GCM the plaintext).
// Output format: [2-byte ctLen][kyber ciphertext][encrypted data]
func EncryptKyber(variant string, plain []byte, pubKey []byte) ([]byte, error) {
	switch variant {
	case "kyber512":
		// check length
		if len(pubKey) != kyber512.PublicKeySize {
			return nil, fmt.Errorf("invalid kyber512 public key size: got %d want %d", len(pubKey), kyber512.PublicKeySize)
		}
		pk := new(kyber512.PublicKey)
		// Unpack panics if size mismatches; length checked above
		pk.Unpack(pubKey)

		ct := make([]byte, kyber512.CiphertextSize)
		ss := make([]byte, kyber512.SharedKeySize)
		pk.EncapsulateTo(ct, ss, nil)

		h := sha256.New()
		h.Write(ss)
		encKey := h.Sum(nil)

		enc, err := encryptAESGCM(plain, encKey)
		if err != nil {
			return nil, err
		}

		out := make([]byte, 2+len(ct)+len(enc))
		binary.BigEndian.PutUint16(out[0:2], uint16(len(ct)))
		copy(out[2:], ct)
		copy(out[2+len(ct):], enc)
		return out, nil

	case "kyber768":
		if len(pubKey) != kyber768.PublicKeySize {
			return nil, fmt.Errorf("invalid kyber768 public key size: got %d want %d", len(pubKey), kyber768.PublicKeySize)
		}
		pk := new(kyber768.PublicKey)
		pk.Unpack(pubKey)

		ct := make([]byte, kyber768.CiphertextSize)
		ss := make([]byte, kyber768.SharedKeySize)
		pk.EncapsulateTo(ct, ss, nil)

		h := sha256.New()
		h.Write(ss)
		encKey := h.Sum(nil)

		enc, err := encryptAESGCM(plain, encKey)
		if err != nil {
			return nil, err
		}

		out := make([]byte, 2+len(ct)+len(enc))
		binary.BigEndian.PutUint16(out[0:2], uint16(len(ct)))
		copy(out[2:], ct)
		copy(out[2+len(ct):], enc)
		return out, nil

	case "kyber1024":
		if len(pubKey) != kyber1024.PublicKeySize {
			return nil, fmt.Errorf("invalid kyber1024 public key size: got %d want %d", len(pubKey), kyber1024.PublicKeySize)
		}
		pk := new(kyber1024.PublicKey)
		pk.Unpack(pubKey)

		ct := make([]byte, kyber1024.CiphertextSize)
		ss := make([]byte, kyber1024.SharedKeySize)
		pk.EncapsulateTo(ct, ss, nil)

		h := sha256.New()
		h.Write(ss)
		encKey := h.Sum(nil)

		enc, err := encryptAESGCM(plain, encKey)
		if err != nil {
			return nil, err
		}

		out := make([]byte, 2+len(ct)+len(enc))
		binary.BigEndian.PutUint16(out[0:2], uint16(len(ct)))
		copy(out[2:], ct)
		copy(out[2+len(ct):], enc)
		return out, nil

	default:
		return nil, fmt.Errorf("unsupported kyber variant: %s", variant)
	}
}

// DecryptKyber reverses EncryptKyber for the provided variant using the private key bytes.
func DecryptKyber(variant string, payload []byte, privKey []byte) ([]byte, error) {
	if len(payload) < 2 {
		return nil, ErrInvalidBlob
	}
	ctLen := int(binary.BigEndian.Uint16(payload[0:2]))
	if len(payload) < 2+ctLen {
		return nil, ErrInvalidBlob
	}
	ct := payload[2 : 2+ctLen]
	enc := payload[2+ctLen:]

	switch variant {
	case "kyber512":
		if len(privKey) != kyber512.PrivateKeySize {
			return nil, fmt.Errorf("invalid kyber512 private key size: got %d want %d", len(privKey), kyber512.PrivateKeySize)
		}
		sk := new(kyber512.PrivateKey)
		sk.Unpack(privKey)

		ss := make([]byte, kyber512.SharedKeySize)
		sk.DecapsulateTo(ss, ct)

		h := sha256.New()
		h.Write(ss)
		decKey := h.Sum(nil)

		return decryptAESGCM(enc, decKey)

	case "kyber768":
		if len(privKey) != kyber768.PrivateKeySize {
			return nil, fmt.Errorf("invalid kyber768 private key size: got %d want %d", len(privKey), kyber768.PrivateKeySize)
		}
		sk := new(kyber768.PrivateKey)
		sk.Unpack(privKey)

		ss := make([]byte, kyber768.SharedKeySize)
		sk.DecapsulateTo(ss, ct)

		h := sha256.New()
		h.Write(ss)
		decKey := h.Sum(nil)

		return decryptAESGCM(enc, decKey)

	case "kyber1024":
		if len(privKey) != kyber1024.PrivateKeySize {
			return nil, fmt.Errorf("invalid kyber1024 private key size: got %d want %d", len(privKey), kyber1024.PrivateKeySize)
		}
		sk := new(kyber1024.PrivateKey)
		sk.Unpack(privKey)

		ss := make([]byte, kyber1024.SharedKeySize)
		sk.DecapsulateTo(ss, ct)

		h := sha256.New()
		h.Write(ss)
		decKey := h.Sum(nil)

		return decryptAESGCM(enc, decKey)

	default:
		return nil, fmt.Errorf("unsupported kyber variant: %s", variant)
	}
}

// Backwards-compatibility convenience wrappers
func EncryptKyber768(plain []byte, pubKey []byte) ([]byte, error) {
	return EncryptKyber("kyber768", plain, pubKey)
}
func DecryptKyber768(payload []byte, privKey []byte) ([]byte, error) {
	return DecryptKyber("kyber768", payload, privKey)
}

// ---------------- Dilithium (sign/verify/generate) helpers ----------------

// GenerateDilithiumKeyPair generates a Dilithium keypair for mode2/mode3/mode5.
func GenerateDilithiumKeyPair(mode string) (pubKey, privKey []byte, err error) {
	switch mode {
	case "dilithium2":
		pub, priv, err := mode2.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		pb, err := pub.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		sb, err := priv.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		return pb, sb, nil

	case "dilithium3":
		pub, priv, err := mode3.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		pb, err := pub.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		sb, err := priv.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		return pb, sb, nil

	case "dilithium5":
		pub, priv, err := mode5.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		pb, err := pub.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		sb, err := priv.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		return pb, sb, nil

	default:
		return nil, nil, fmt.Errorf("unsupported dilithium mode: %s", mode)
	}
}

// SignDilithium signs message using the specified mode ("dilithium2","dilithium3","dilithium5").
// It uses the mode's Scheme to unmarshal the private key and produce a signature.
func SignDilithium(mode string, message []byte, privKey []byte) ([]byte, error) {
	var scheme sign.Scheme
	switch mode {
	case "dilithium2":
		scheme = mode2.Scheme()
	case "dilithium3":
		scheme = mode3.Scheme()
	case "dilithium5":
		scheme = mode5.Scheme()
	default:
		return nil, fmt.Errorf("unsupported dilithium mode: %s", mode)
	}

	sk, err := scheme.UnmarshalBinaryPrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}

	sig := scheme.Sign(sk, message, nil)
	return sig, nil
}

// VerifyDilithium verifies signature for the specified mode.
func VerifyDilithium(mode string, message, signature, pubKey []byte) (bool, error) {
	var scheme sign.Scheme
	switch mode {
	case "dilithium2":
		scheme = mode2.Scheme()
	case "dilithium3":
		scheme = mode3.Scheme()
	case "dilithium5":
		scheme = mode5.Scheme()
	default:
		return false, fmt.Errorf("unsupported dilithium mode: %s", mode)
	}

	pk, err := scheme.UnmarshalBinaryPublicKey(pubKey)
	if err != nil {
		return false, fmt.Errorf("invalid public key: %w", err)
	}

	ok := scheme.Verify(pk, message, signature, nil)
	return ok, nil
}

// Convenience wrappers for backward compatibility
func GenerateDilithium3KeyPair() ([]byte, []byte, error) {
	return GenerateDilithiumKeyPair("dilithium3")
}
func SignDilithium3(message []byte, privKey []byte) ([]byte, error) {
	return SignDilithium("dilithium3", message, privKey)
}
func VerifyDilithium3(message, signature, pubKey []byte) (bool, error) {
	return VerifyDilithium("dilithium3", message, signature, pubKey)
}
