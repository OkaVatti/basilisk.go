package encrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/twofish"

	sha3x "golang.org/x/crypto/sha3"
)

// --- Algorithm constants ---
const (
	AlgAESGCM       = "aes-gcm"
	AlgAES128GCM    = "aes128-gcm"
	AlgAES192GCM    = "aes192-gcm"
	AlgAES256GCM    = "aes256-gcm"
	AlgChaCha20     = "chacha20-poly1305"
	AlgXChaCha20    = "xchacha20-poly1305"
	AlgBlowfish     = "blowfish-cbc-hmac"
	AlgTwofish      = "twofish-gcm"
	AlgTwofishCBC   = "twofish-cbc-hmac"
	AlgSnakefish    = "snakefish"     // Blowfish + Serpent S-boxes
	AlgAESerpent    = "aeserpent"     // AES-GCM + Serpent transform
	AlgEC2S         = "ec2s"          // Elliptic Curve + Serpent
	AlgBasilisk     = "basilisk"      // Full custom: EC + Serpent + ChaCha20
	AlgECIES        = "ecies"         // Standard ECIES
	AlgECIESSerpent = "ecies-serpent" // ECIES with Serpent post-processing
)

// --- KDF constants and codes ---
const (
	KDFScrypt   = "scrypt"
	KDFArgon2i  = "argon2i"
	KDFArgon2d  = "argon2d"
	KDFArgon2id = "argon2id"
)

const (
	kdfCodeScrypt   = 0x01
	kdfCodeArgon2i  = 0x02
	kdfCodeArgon2d  = 0x03
	kdfCodeArgon2id = 0x04
)

// Exported defaults (so other packages can reference them)
var (
	// scrypt defaults (exported only as values to be used in flags)
	DefaultScryptN      = 1 << 15
	DefaultScryptR      = 8
	DefaultScryptP      = 1
	DefaultScryptKeyLen = 32

	// Argon2 defaults (exported)
	DefaultArgonTime    uint32 = 1
	DefaultArgonMemory  uint32 = 64 * 1024 // KiB
	DefaultArgonThreads uint8  = 4
)

// --- Error values ---
var (
	ErrUnsupportedAlg    = errors.New("unsupported algorithm")
	ErrInvalidBlob       = errors.New("invalid encrypted blob")
	ErrUnsupportedFormat = errors.New("unsupported encryption format")
	ErrInvalidKeySize    = errors.New("invalid key size")
)

// --- utilities ---

func randBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(rand.Reader, b)
	return b, err
}

func computeHMAC(key []byte, data ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	for _, d := range data {
		h.Write(d)
	}
	return h.Sum(nil)
}

func computeHMACSHA512(key []byte, data ...[]byte) []byte {
	h := hmac.New(sha512.New, key)
	for _, d := range data {
		h.Write(d)
	}
	return h.Sum(nil)
}

func algToCode(alg string) (byte, error) {
	switch alg {
	case AlgAESGCM, AlgAES256GCM:
		return 0x01, nil
	case AlgChaCha20:
		return 0x02, nil
	case AlgBlowfish:
		return 0x03, nil
	case AlgAES128GCM:
		return 0x04, nil
	case AlgAES192GCM:
		return 0x05, nil
	case AlgTwofish:
		return 0x06, nil
	case AlgTwofishCBC:
		return 0x07, nil
	case AlgXChaCha20:
		return 0x08, nil
	case AlgSnakefish:
		return 0x09, nil
	case AlgAESerpent:
		return 0x0A, nil
	case AlgEC2S:
		return 0x0B, nil
	case AlgBasilisk:
		return 0x0C, nil
	case AlgECIES:
		return 0x0D, nil
	case AlgECIESSerpent:
		return 0x0E, nil
	default:
		return 0, ErrUnsupportedAlg
	}
}

func codeToAlg(code byte) (string, error) {
	switch code {
	case 0x01:
		return AlgAES256GCM, nil
	case 0x02:
		return AlgChaCha20, nil
	case 0x03:
		return AlgBlowfish, nil
	case 0x04:
		return AlgAES128GCM, nil
	case 0x05:
		return AlgAES192GCM, nil
	case 0x06:
		return AlgTwofish, nil
	case 0x07:
		return AlgTwofishCBC, nil
	case 0x08:
		return AlgXChaCha20, nil
	case 0x09:
		return AlgSnakefish, nil
	case 0x0A:
		return AlgAESerpent, nil
	case 0x0B:
		return AlgEC2S, nil
	case 0x0C:
		return AlgBasilisk, nil
	case 0x0D:
		return AlgECIES, nil
	case 0x0E:
		return AlgECIESSerpent, nil
	default:
		return "", ErrUnsupportedAlg
	}
}

func keyLenForAlg(alg string) (int, error) {
	switch alg {
	case AlgAESGCM, AlgAES256GCM, AlgAESerpent:
		return 32, nil // AES-256
	case AlgAES192GCM:
		return 24, nil // AES-192
	case AlgAES128GCM:
		return 16, nil // AES-128
	case AlgChaCha20, AlgXChaCha20, AlgBasilisk:
		return chacha20poly1305.KeySize, nil
	case AlgBlowfish, AlgSnakefish:
		return 32, nil // 32 bytes for Blowfish (supports up to 56)
	case AlgTwofish, AlgTwofishCBC:
		return 32, nil // Twofish supports 16, 24, or 32
	case AlgEC2S:
		return 32, nil // For symmetric part
	case AlgECIES, AlgECIESSerpent:
		return 32, nil // For ECIES shared secret derivation
	default:
		return 0, ErrUnsupportedAlg
	}
}

// --- PKCS7 padding (for CBC modes) ---
func pkcs7Pad(data []byte, blockSize int) []byte {
	pad := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := 0; i < pad; i++ {
		out[len(data)+i] = byte(pad)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, fmt.Errorf("invalid padding")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize {
		return nil, fmt.Errorf("invalid padding value")
	}
	for i := len(data) - pad; i < len(data); i++ {
		if int(data[i]) != pad {
			return nil, fmt.Errorf("invalid padding byte")
		}
	}
	return data[:len(data)-pad], nil
}

// --- Encryption primitives ---

// AES-GCM variants
func encryptAESGCM(plain, key []byte) ([]byte, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(c)
	if err != nil {
		return nil, err
	}
	nonce, err := randBytes(g.NonceSize())
	if err != nil {
		return nil, err
	}
	ct := g.Seal(nil, nonce, plain, nil)
	return append(nonce, ct...), nil
}

func decryptAESGCM(payload, key []byte) ([]byte, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(c)
	if err != nil {
		return nil, err
	}
	ns := g.NonceSize()
	if len(payload) < ns {
		return nil, ErrInvalidBlob
	}
	nonce := payload[:ns]
	ct := payload[ns:]
	return g.Open(nil, nonce, ct, nil)
}

// ChaCha20-Poly1305
func encryptChaCha20Poly1305(plain, key []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	nonce, err := randBytes(aead.NonceSize())
	if err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, plain, nil)
	return append(nonce, ct...), nil
}

func decryptChaCha20Poly1305(payload, key []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(payload) < ns {
		return nil, ErrInvalidBlob
	}
	nonce := payload[:ns]
	ct := payload[ns:]
	return aead.Open(nil, nonce, ct, nil)
}

// XChaCha20-Poly1305
func encryptXChaCha20Poly1305(plain, key []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce, err := randBytes(aead.NonceSize())
	if err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, plain, nil)
	return append(nonce, ct...), nil
}

func decryptXChaCha20Poly1305(payload, key []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(payload) < ns {
		return nil, ErrInvalidBlob
	}
	nonce := payload[:ns]
	ct := payload[ns:]
	return aead.Open(nil, nonce, ct, nil)
}

// Blowfish-CBC + HMAC-SHA256
func encryptBlowfishCBC_HMAC(plain, key []byte) ([]byte, error) {
	c, err := blowfish.NewCipher(key)
	if err != nil {
		return nil, err
	}
	bsize := blowfish.BlockSize
	iv, err := randBytes(bsize)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(plain, bsize)
	ct := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(c, iv)
	mode.CryptBlocks(ct, padded)
	hk := sha256.Sum256(key)
	mac := computeHMAC(hk[:], iv, ct)
	out := make([]byte, 0, len(iv)+len(ct)+len(mac))
	out = append(out, iv...)
	out = append(out, ct...)
	out = append(out, mac...)
	return out, nil
}

func decryptBlowfishCBC_HMAC(payload, key []byte) ([]byte, error) {
	if len(payload) < blowfish.BlockSize+sha256.Size {
		return nil, ErrInvalidBlob
	}
	bsize := blowfish.BlockSize
	iv := payload[:bsize]
	macStart := len(payload) - sha256.Size
	ct := payload[bsize:macStart]
	mac := payload[macStart:]
	hk := sha256.Sum256(key)
	expected := computeHMAC(hk[:], iv, ct)
	if !hmac.Equal(expected, mac) {
		return nil, fmt.Errorf("HMAC verification failed")
	}
	c, err := blowfish.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ct)%bsize != 0 {
		return nil, fmt.Errorf("invalid block alignment")
	}
	pt := make([]byte, len(ct))
	mode := cipher.NewCBCDecrypter(c, iv)
	mode.CryptBlocks(pt, ct)
	return pkcs7Unpad(pt, bsize)
}

// Twofish-GCM
func encryptTwofishGCM(plain, key []byte) ([]byte, error) {
	c, err := twofish.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(c)
	if err != nil {
		return nil, err
	}
	nonce, err := randBytes(g.NonceSize())
	if err != nil {
		return nil, err
	}
	ct := g.Seal(nil, nonce, plain, nil)
	return append(nonce, ct...), nil
}

func decryptTwofishGCM(payload, key []byte) ([]byte, error) {
	c, err := twofish.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(c)
	if err != nil {
		return nil, err
	}
	ns := g.NonceSize()
	if len(payload) < ns {
		return nil, ErrInvalidBlob
	}
	nonce := payload[:ns]
	ct := payload[ns:]
	return g.Open(nil, nonce, ct, nil)
}

// Twofish-CBC + HMAC
func encryptTwofishCBC_HMAC(plain, key []byte) ([]byte, error) {
	c, err := twofish.NewCipher(key)
	if err != nil {
		return nil, err
	}
	bsize := c.BlockSize()
	iv, err := randBytes(bsize)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(plain, bsize)
	ct := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(c, iv)
	mode.CryptBlocks(ct, padded)
	hk := sha256.Sum256(key)
	mac := computeHMAC(hk[:], iv, ct)
	out := make([]byte, 0, len(iv)+len(ct)+len(mac))
	out = append(out, iv...)
	out = append(out, ct...)
	out = append(out, mac...)
	return out, nil
}

func decryptTwofishCBC_HMAC(payload, key []byte) ([]byte, error) {
	// Get block size by creating a cipher instance with a temporary key of correct length.
	c, err := twofish.NewCipher(make([]byte, 32))
	if err != nil {
		return nil, err
	}
	bsize := c.BlockSize()
	if len(payload) < bsize+sha256.Size {
		return nil, ErrInvalidBlob
	}
	iv := payload[:bsize]
	macStart := len(payload) - sha256.Size
	ct := payload[bsize:macStart]
	mac := payload[macStart:]
	hk := sha256.Sum256(key)
	expected := computeHMAC(hk[:], iv, ct)
	if !hmac.Equal(expected, mac) {
		return nil, fmt.Errorf("HMAC verification failed")
	}
	c2, err := twofish.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ct)%bsize != 0 {
		return nil, fmt.Errorf("invalid block alignment")
	}
	pt := make([]byte, len(ct))
	mode := cipher.NewCBCDecrypter(c2, iv)
	mode.CryptBlocks(pt, ct)
	return pkcs7Unpad(pt, bsize)
}

// --- Custom Serpent-based algorithms ---

// (Serpent transform placeholders left as-is; ensure you implement SerpentTransform/Inverse if you use them)
func encryptSnakefish(plain, key []byte) ([]byte, error) {
	transformed := SerpentTransform(plain, key)
	return encryptBlowfishCBC_HMAC(transformed, key)
}

func decryptSnakefish(payload, key []byte) ([]byte, error) {
	plain, err := decryptBlowfishCBC_HMAC(payload, key)
	if err != nil {
		return nil, err
	}
	return SerpentInverseTransform(plain, key), nil
}

func encryptAESerpent(plain, key []byte) ([]byte, error) {
	encrypted, err := encryptAESGCM(plain, key)
	if err != nil {
		return nil, err
	}
	return SerpentTransform(encrypted, key), nil
}

func decryptAESerpent(payload, key []byte) ([]byte, error) {
	untransformed := SerpentInverseTransform(payload, key)
	return decryptAESGCM(untransformed, key)
}

// EC2S / Basilisk / ECIES functions left as-is but they use sha3x for SHA3 and Keccak-derived keys.
func encryptEC2S(plain []byte, pubKey *ecdsa.PublicKey) ([]byte, error) {
	ephemeralKey, err := ecdsa.GenerateKey(pubKey.Curve, rand.Reader)
	if err != nil {
		return nil, err
	}

	sharedX, _ := pubKey.Curve.ScalarMult(pubKey.X, pubKey.Y, ephemeralKey.D.Bytes())
	sharedSecret := sharedX.Bytes()

	h := sha3x.New256()
	h.Write(sharedSecret)
	encKey := h.Sum(nil)

	encrypted, err := encryptAESGCM(plain, encKey)
	if err != nil {
		return nil, err
	}

	transformed := SerpentTransform(encrypted, encKey)

	ephPubBytes := elliptic.Marshal(ephemeralKey.Curve, ephemeralKey.PublicKey.X, ephemeralKey.PublicKey.Y)

	out := make([]byte, 2+len(ephPubBytes)+len(transformed))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(ephPubBytes)))
	copy(out[2:], ephPubBytes)
	copy(out[2+len(ephPubBytes):], transformed)

	return out, nil
}

func decryptEC2S(payload []byte, privKey *ecdsa.PrivateKey) ([]byte, error) {
	if len(payload) < 2 {
		return nil, ErrInvalidBlob
	}

	ephPubLen := int(binary.BigEndian.Uint16(payload[0:2]))
	if len(payload) < 2+ephPubLen {
		return nil, ErrInvalidBlob
	}

	ephPubBytes := payload[2 : 2+ephPubLen]
	transformed := payload[2+ephPubLen:]

	ephPubX, ephPubY := elliptic.Unmarshal(privKey.Curve, ephPubBytes)
	if ephPubX == nil {
		return nil, fmt.Errorf("invalid ephemeral public key")
	}

	sharedX, _ := privKey.Curve.ScalarMult(ephPubX, ephPubY, privKey.D.Bytes())
	sharedSecret := sharedX.Bytes()

	h := sha3x.New256()
	h.Write(sharedSecret)
	decKey := h.Sum(nil)

	encrypted := SerpentInverseTransform(transformed, decKey)

	return decryptAESGCM(encrypted, decKey)
}

func encryptBasilisk(plain []byte, pubKey *ecdsa.PublicKey) ([]byte, error) {
	ephemeralKey, err := ecdsa.GenerateKey(pubKey.Curve, rand.Reader)
	if err != nil {
		return nil, err
	}

	sharedX, _ := pubKey.Curve.ScalarMult(pubKey.X, pubKey.Y, ephemeralKey.D.Bytes())
	sharedSecret := sharedX.Bytes()

	h := sha3x.New512()
	h.Write(sharedSecret)
	derived := h.Sum(nil)
	chacha20Key := derived[:32]
	serpentKey := derived[32:64]

	transformed := SerpentTransform(plain, serpentKey)

	encrypted, err := encryptChaCha20Poly1305(transformed, chacha20Key)
	if err != nil {
		return nil, err
	}

	doubleTransformed := SerpentTransform(encrypted, serpentKey)

	ephPubBytes := elliptic.Marshal(ephemeralKey.Curve, ephemeralKey.PublicKey.X, ephemeralKey.PublicKey.Y)

	out := make([]byte, 2+len(ephPubBytes)+len(doubleTransformed))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(ephPubBytes)))
	copy(out[2:], ephPubBytes)
	copy(out[2+len(ephPubBytes):], doubleTransformed)

	return out, nil
}

func decryptBasilisk(payload []byte, privKey *ecdsa.PrivateKey) ([]byte, error) {
	if len(payload) < 2 {
		return nil, ErrInvalidBlob
	}

	ephPubLen := int(binary.BigEndian.Uint16(payload[0:2]))
	if len(payload) < 2+ephPubLen {
		return nil, ErrInvalidBlob
	}

	ephPubBytes := payload[2 : 2+ephPubLen]
	doubleTransformed := payload[2+ephPubLen:]

	ephPubX, ephPubY := elliptic.Unmarshal(privKey.Curve, ephPubBytes)
	if ephPubX == nil {
		return nil, fmt.Errorf("invalid ephemeral public key")
	}

	sharedX, _ := privKey.Curve.ScalarMult(ephPubX, ephPubY, privKey.D.Bytes())
	sharedSecret := sharedX.Bytes()

	h := sha3x.New512()
	h.Write(sharedSecret)
	derived := h.Sum(nil)
	chacha20Key := derived[:32]
	serpentKey := derived[32:64]

	encrypted := SerpentInverseTransform(doubleTransformed, serpentKey)

	transformed, err := decryptChaCha20Poly1305(encrypted, chacha20Key)
	if err != nil {
		return nil, err
	}

	return SerpentInverseTransform(transformed, serpentKey), nil
}

func encryptECIES(plain []byte, pubKey *ecdsa.PublicKey) ([]byte, error) {
	ephemeralKey, err := ecdsa.GenerateKey(pubKey.Curve, rand.Reader)
	if err != nil {
		return nil, err
	}

	sharedX, _ := pubKey.Curve.ScalarMult(pubKey.X, pubKey.Y, ephemeralKey.D.Bytes())
	sharedSecret := sharedX.Bytes()

	h := sha256.New()
	h.Write(sharedSecret)
	encKey := h.Sum(nil)

	encrypted, err := encryptAESGCM(plain, encKey)
	if err != nil {
		return nil, err
	}

	ephPubBytes := elliptic.Marshal(ephemeralKey.Curve, ephemeralKey.PublicKey.X, ephemeralKey.PublicKey.Y)

	out := make([]byte, 2+len(ephPubBytes)+len(encrypted))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(ephPubBytes)))
	copy(out[2:], ephPubBytes)
	copy(out[2+len(ephPubBytes):], encrypted)

	return out, nil
}

func decryptECIES(payload []byte, privKey *ecdsa.PrivateKey) ([]byte, error) {
	if len(payload) < 2 {
		return nil, ErrInvalidBlob
	}

	ephPubLen := int(binary.BigEndian.Uint16(payload[0:2]))
	if len(payload) < 2+ephPubLen {
		return nil, ErrInvalidBlob
	}

	ephPubBytes := payload[2 : 2+ephPubLen]
	encrypted := payload[2+ephPubLen:]

	ephPubX, ephPubY := elliptic.Unmarshal(privKey.Curve, ephPubBytes)
	if ephPubX == nil {
		return nil, fmt.Errorf("invalid ephemeral public key")
	}

	sharedX, _ := privKey.Curve.ScalarMult(ephPubX, ephPubY, privKey.D.Bytes())
	sharedSecret := sharedX.Bytes()

	h := sha256.New()
	h.Write(sharedSecret)
	decKey := h.Sum(nil)

	return decryptAESGCM(encrypted, decKey)
}

func encryptECIESSerpent(plain []byte, pubKey *ecdsa.PublicKey) ([]byte, error) {
	encrypted, err := encryptECIES(plain, pubKey)
	if err != nil {
		return nil, err
	}

	h := sha3x.New256()
	h.Write(pubKey.X.Bytes())
	h.Write(pubKey.Y.Bytes())
	serpentKey := h.Sum(nil)

	return SerpentTransform(encrypted, serpentKey), nil
}

func decryptECIESSerpent(payload []byte, privKey *ecdsa.PrivateKey) ([]byte, error) {
	h := sha3x.New256()
	h.Write(privKey.PublicKey.X.Bytes())
	h.Write(privKey.PublicKey.Y.Bytes())
	serpentKey := h.Sum(nil)

	untransformed := SerpentInverseTransform(payload, serpentKey)

	return decryptECIES(untransformed, privKey)
}

// ----------------- Hybrid RSA-wrapped encryption -----------------

// Format (hybrid):
// [2 bytes keyLen][encryptedKey][algCode(1)][payload...]
func EncryptHybrid(plain []byte, pub *rsa.PublicKey, alg string) ([]byte, error) {
	klen, err := keyLenForAlg(alg)
	if err != nil {
		return nil, err
	}
	sym, err := randBytes(klen)
	if err != nil {
		return nil, err
	}

	var payload []byte
	switch alg {
	case AlgAESGCM, AlgAES256GCM:
		payload, err = encryptAESGCM(plain, sym)
	case AlgAES128GCM:
		if len(sym) != 16 {
			return nil, ErrInvalidKeySize
		}
		payload, err = encryptAESGCM(plain, sym)
	case AlgAES192GCM:
		if len(sym) != 24 {
			return nil, ErrInvalidKeySize
		}
		payload, err = encryptAESGCM(plain, sym)
	case AlgChaCha20:
		payload, err = encryptChaCha20Poly1305(plain, sym)
	case AlgXChaCha20:
		payload, err = encryptXChaCha20Poly1305(plain, sym)
	case AlgBlowfish:
		payload, err = encryptBlowfishCBC_HMAC(plain, sym)
	case AlgTwofish:
		payload, err = encryptTwofishGCM(plain, sym)
	case AlgTwofishCBC:
		payload, err = encryptTwofishCBC_HMAC(plain, sym)
	case AlgSnakefish:
		payload, err = encryptSnakefish(plain, sym)
	case AlgAESerpent:
		payload, err = encryptAESerpent(plain, sym)
	default:
		return nil, ErrUnsupportedAlg
	}
	if err != nil {
		return nil, err
	}

	encKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, sym, nil)
	if err != nil {
		return nil, err
	}
	code, _ := algToCode(alg)
	keyLen := len(encKey)
	out := make([]byte, 2+keyLen+1+len(payload))
	out[0] = byte(keyLen >> 8)
	out[1] = byte(keyLen & 0xff)
	copy(out[2:], encKey)
	out[2+keyLen] = code
	copy(out[2+keyLen+1:], payload)
	return out, nil
}
func DecryptHybrid(blob []byte, priv *rsa.PrivateKey) ([]byte, error) {
	if len(blob) < 3 {
		return nil, ErrInvalidBlob
	}
	keyLen := int(blob[0])<<8 | int(blob[1])
	if keyLen <= 0 || len(blob) < 2+keyLen+1 {
		return nil, ErrInvalidBlob
	}
	encKey := blob[2 : 2+keyLen]
	code := blob[2+keyLen]
	payload := blob[2+keyLen+1:]

	sym, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, encKey, nil)
	if err != nil {
		return nil, err
	}
	alg, err := codeToAlg(code)
	if err != nil {
		return nil, err
	}
	switch alg {
	case AlgAES256GCM, AlgAES192GCM, AlgAES128GCM:
		return decryptAESGCM(payload, sym)
	case AlgChaCha20:
		return decryptChaCha20Poly1305(payload, sym)
	case AlgXChaCha20:
		return decryptXChaCha20Poly1305(payload, sym)
	case AlgBlowfish:
		return decryptBlowfishCBC_HMAC(payload, sym)
	case AlgTwofish:
		return decryptTwofishGCM(payload, sym)
	case AlgTwofishCBC:
		return decryptTwofishCBC_HMAC(payload, sym)
	case AlgSnakefish:
		return decryptSnakefish(payload, sym)
	case AlgAESerpent:
		return decryptAESerpent(payload, sym)
	default:
		return nil, ErrUnsupportedAlg
	}

}

// ----------------- EC-wrapped encryption -----------------
// Format: varies by algorithm, but general pattern is EC key exchange + symmetric encryption
func EncryptEC(plain []byte, pub *ecdsa.PublicKey, alg string) ([]byte, error) {
	switch alg {
	case AlgEC2S:
		return encryptEC2S(plain, pub)
	case AlgBasilisk:
		return encryptBasilisk(plain, pub)
	case AlgECIES:
		return encryptECIES(plain, pub)
	case AlgECIESSerpent:
		return encryptECIESSerpent(plain, pub)
	default:
		return nil, fmt.Errorf("algorithm %s not supported for EC encryption", alg)
	}
}
func DecryptEC(blob []byte, priv *ecdsa.PrivateKey, alg string) ([]byte, error) {
	switch alg {
	case AlgEC2S:
		return decryptEC2S(blob, priv)
	case AlgBasilisk:
		return decryptBasilisk(blob, priv)
	case AlgECIES:
		return decryptECIES(blob, priv)
	case AlgECIESSerpent:
		return decryptECIESSerpent(blob, priv)
	default:
		return nil, fmt.Errorf("algorithm %s not supported for EC decryption", alg)
	}
}

// ----------------- Password-mode encryption -----------------
func kdfNameToCode(kdf string) (byte, error) {
	switch kdf {
	case KDFScrypt:
		return kdfCodeScrypt, nil
	case KDFArgon2i:
		return kdfCodeArgon2i, nil
	case KDFArgon2d:
		return kdfCodeArgon2d, nil
	case KDFArgon2id:
		return kdfCodeArgon2id, nil
	default:
		return 0, fmt.Errorf("unknown kdf: %s", kdf)
	}
}
func codeToKDF(code byte) (string, error) {
	switch code {
	case kdfCodeScrypt:
		return KDFScrypt, nil
	case kdfCodeArgon2i:
		return KDFArgon2i, nil
	case kdfCodeArgon2d:
		return KDFArgon2d, nil
	case kdfCodeArgon2id:
		return KDFArgon2id, nil
	default:
		return "", fmt.Errorf("unknown kdf code: %02x", code)
	}
}

type ArgonParams struct {
	Time    uint32
	Memory  uint32
	Threads uint8
}

func deriveKeyWithParams(password string, salt []byte, keyLen int, kdf string, aparams *ArgonParams) ([]byte, error) {
	switch kdf {
	case KDFScrypt:
		return scrypt.Key([]byte(password), salt, DefaultScryptN, DefaultScryptR, DefaultScryptP, keyLen)
	case KDFArgon2i:
		t := DefaultArgonTime
		mem := DefaultArgonMemory
		th := DefaultArgonThreads
		if aparams != nil {
			if aparams.Time != 0 {
				t = aparams.Time
			}
			if aparams.Memory != 0 {
				mem = aparams.Memory
			}
			if aparams.Threads != 0 {
				th = aparams.Threads
			}
		}
		return argon2.Key([]byte(password), salt, t, mem, th, uint32(keyLen)), nil
	case KDFArgon2d:
		t := DefaultArgonTime
		mem := DefaultArgonMemory
		th := DefaultArgonThreads
		if aparams != nil {
			if aparams.Time != 0 {
				t = aparams.Time
			}
			if aparams.Memory != 0 {
				mem = aparams.Memory
			}
			if aparams.Threads != 0 {
				th = aparams.Threads
			}
		}
		// Note: Go's x/crypto/argon2 doesn't expose Argon2d separately
		// Using Argon2i as fallback (in production, use a library with Argon2d support)
		return argon2.Key([]byte(password), salt, t, mem, th, uint32(keyLen)), nil
	case KDFArgon2id:
		t := DefaultArgonTime
		mem := DefaultArgonMemory
		th := DefaultArgonThreads
		if aparams != nil {
			if aparams.Time != 0 {
				t = aparams.Time
			}
			if aparams.Memory != 0 {
				mem = aparams.Memory
			}
			if aparams.Threads != 0 {
				th = aparams.Threads
			}
		}
		return argon2.IDKey([]byte(password), salt, t, mem, th, uint32(keyLen)), nil
	default:
		return nil, fmt.Errorf("unsupported kdf: %s", kdf)
	}
}
func EncryptWithPassword(plain []byte, password, alg, kdf string, aparams *ArgonParams) ([]byte, error) {
	salt, err := randBytes(16)
	if err != nil {
		return nil, err
	}
	klen, err := keyLenForAlg(alg)
	if err != nil {
		return nil, err
	}
	key, err := deriveKeyWithParams(password, salt, klen, kdf, aparams)
	if err != nil {
		return nil, err
	}

	var payload []byte
	switch alg {
	case AlgAESGCM, AlgAES256GCM:
		payload, err = encryptAESGCM(plain, key)
	case AlgAES128GCM:
		payload, err = encryptAESGCM(plain, key[:16])
	case AlgAES192GCM:
		payload, err = encryptAESGCM(plain, key[:24])
	case AlgChaCha20:
		payload, err = encryptChaCha20Poly1305(plain, key)
	case AlgXChaCha20:
		payload, err = encryptXChaCha20Poly1305(plain, key)
	case AlgBlowfish:
		payload, err = encryptBlowfishCBC_HMAC(plain, key)
	case AlgTwofish:
		payload, err = encryptTwofishGCM(plain, key)
	case AlgTwofishCBC:
		payload, err = encryptTwofishCBC_HMAC(plain, key)
	case AlgSnakefish:
		payload, err = encryptSnakefish(plain, key)
	case AlgAESerpent:
		payload, err = encryptAESerpent(plain, key)
	default:
		return nil, ErrUnsupportedAlg
	}
	if err != nil {
		return nil, err
	}

	kdfCode, err := kdfNameToCode(kdf)
	if err != nil {
		return nil, err
	}
	algCode, _ := algToCode(alg)

	buf := bytes.NewBuffer(nil)
	buf.WriteByte(0)
	buf.WriteByte(0)
	buf.WriteByte(0x02)
	buf.WriteByte(algCode)
	buf.WriteByte(kdfCode)

	if kdf == KDFScrypt {
		buf.WriteByte(0)
	} else {
		buf.WriteByte(9)
		t := DefaultArgonTime
		mem := DefaultArgonMemory
		th := DefaultArgonThreads
		if aparams != nil {
			if aparams.Time != 0 {
				t = aparams.Time
			}
			if aparams.Memory != 0 {
				mem = aparams.Memory
			}
			if aparams.Threads != 0 {
				th = aparams.Threads
			}
		}
		b := make([]byte, 9)
		binary.BigEndian.PutUint32(b[0:4], uint32(t))
		binary.BigEndian.PutUint32(b[4:8], uint32(mem))
		b[8] = byte(th)
		buf.Write(b)
	}

	buf.WriteByte(byte(len(salt)))
	buf.Write(salt)
	buf.Write(payload)

	return buf.Bytes(), nil
}
func DecryptWithPassword(blob []byte, password string) ([]byte, error) {
	if len(blob) < 6 {
		return nil, ErrInvalidBlob
	}
	if blob[0] != 0 || blob[1] != 0 || blob[2] != 0x02 {
		return nil, ErrUnsupportedFormat
	}
	algCode := blob[3]
	kdfCode := blob[4]
	paramLen := int(blob[5])
	if len(blob) < 6+paramLen+1 {
		return nil, ErrInvalidBlob
	}
	paramsStart := 6
	paramsEnd := paramsStart + paramLen
	params := blob[paramsStart:paramsEnd]
	if len(blob) < paramsEnd+1 {
		return nil, ErrInvalidBlob
	}
	saltLen := int(blob[paramsEnd])
	if len(blob) < paramsEnd+1+saltLen {
		return nil, ErrInvalidBlob
	}
	salt := blob[paramsEnd+1 : paramsEnd+1+saltLen]
	payload := blob[paramsEnd+1+saltLen:]

	kdfName, err := codeToKDF(kdfCode)
	if err != nil {
		return nil, err
	}
	algName, err := codeToAlg(algCode)
	if err != nil {
		return nil, err
	}
	klen, err := keyLenForAlg(algName)
	if err != nil {
		return nil, err
	}

	var aparams *ArgonParams
	if kdfName != KDFScrypt {
		if paramLen != 9 || len(params) != 9 {
			return nil, fmt.Errorf("invalid argon2 params")
		}
		t := binary.BigEndian.Uint32(params[0:4])
		mem := binary.BigEndian.Uint32(params[4:8])
		th := uint8(params[8])
		aparams = &ArgonParams{
			Time:    t,
			Memory:  mem,
			Threads: th,
		}
	}

	key, err := deriveKeyWithParams(password, salt, klen, kdfName, aparams)
	if err != nil {
		return nil, err
	}

	switch algName {
	case AlgAES256GCM:
		return decryptAESGCM(payload, key)
	case AlgAES128GCM:
		return decryptAESGCM(payload, key[:16])
	case AlgAES192GCM:
		return decryptAESGCM(payload, key[:24])
	case AlgChaCha20:
		return decryptChaCha20Poly1305(payload, key)
	case AlgXChaCha20:
		return decryptXChaCha20Poly1305(payload, key)
	case AlgBlowfish:
		return decryptBlowfishCBC_HMAC(payload, key)
	case AlgTwofish:
		return decryptTwofishGCM(payload, key)
	case AlgTwofishCBC:
		return decryptTwofishCBC_HMAC(payload, key)
	case AlgSnakefish:
		return decryptSnakefish(payload, key)
	case AlgAESerpent:
		return decryptAESerpent(payload, key)
	default:
		return nil, ErrUnsupportedAlg
	}

}
func DecryptBlob(blob []byte, priv *rsa.PrivateKey, password string) ([]byte, error) {
	if len(blob) < 3 {
		return nil, ErrInvalidBlob
	}
	if blob[0] == 0 && blob[1] == 0 && blob[2] == 0x02 {
		if password == "" {
			return nil, fmt.Errorf("password required for this blob")
		}
		return DecryptWithPassword(blob, password)
	}

	keyLen := int(blob[0])<<8 | int(blob[1])
	if keyLen > 0 {
		if priv == nil {
			return nil, fmt.Errorf("private key required to decrypt RSA-wrapped blob")
		}
		return DecryptHybrid(blob, priv)
	}

	return nil, ErrUnsupportedFormat

}

// --- Hash functions ---
func SHA256(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}
func SHA512(data []byte) []byte {
	h := sha512.Sum512(data)
	return h[:]
}
func SHA3_256(data []byte) []byte {
	h := sha3x.New256()
	h.Write(data)
	return h.Sum(nil)
}
func SHA3_512(data []byte) []byte {
	h := sha3x.New512()
	h.Write(data)
	return h.Sum(nil)
}
func Keccak256(data []byte) []byte {
	h := sha3x.NewLegacyKeccak256()
	h.Write(data)
	return h.Sum(nil)
}

func Keccak512(data []byte) []byte {
	h := sha3x.NewLegacyKeccak512()
	h.Write(data)
	return h.Sum(nil)
}

func SHAKE128(data []byte, outputLen int) []byte {
	h := sha3x.NewShake128()
	h.Write(data)
	out := make([]byte, outputLen)
	if _, err := h.Read(out); err != nil {
		return nil
	}
	return out
}

func SHAKE256(data []byte, outputLen int) []byte {
	h := sha3x.NewShake256()
	h.Write(data)
	out := make([]byte, outputLen)
	if _, err := h.Read(out); err != nil {
		return nil
	}
	return out
}
