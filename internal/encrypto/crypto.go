package encrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
)

// --- Algorithm constants ---
const (
	AlgAESGCM   = "aes-gcm"
	AlgChaCha20 = "chacha20-poly1305"
	AlgBlowfish = "blowfish-cbc-hmac"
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

func algToCode(alg string) (byte, error) {
	switch alg {
	case AlgAESGCM:
		return 0x01, nil
	case AlgChaCha20:
		return 0x02, nil
	case AlgBlowfish:
		return 0x03, nil
	default:
		return 0, ErrUnsupportedAlg
	}
}

func codeToAlg(code byte) (string, error) {
	switch code {
	case 0x01:
		return AlgAESGCM, nil
	case 0x02:
		return AlgChaCha20, nil
	case 0x03:
		return AlgBlowfish, nil
	default:
		return "", ErrUnsupportedAlg
	}
}

func keyLenForAlg(alg string) (int, error) {
	switch alg {
	case AlgAESGCM:
		return 32, nil // AES-256
	case AlgChaCha20:
		return chacha20poly1305.KeySize, nil
	case AlgBlowfish:
		return 32, nil // choose 32 bytes for consistency (Blowfish supports up to 56)
	default:
		return 0, ErrUnsupportedAlg
	}
}

// --- PKCS7 padding (Blowfish-CBC) ---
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

// Blowfish-CBC + HMAC-SHA256 (HMAC key derived from cipher key via SHA-256)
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

// ----------------- Hybrid RSA-wrapped encryption -----------------

// Format (hybrid):
// [2 bytes keyLen][encryptedKey][algCode(1)][payload...]
// algCode indicates symmetric algorithm (aes-gcm, chacha20, blowfish)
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
	case AlgAESGCM:
		payload, err = encryptAESGCM(plain, sym)
	case AlgChaCha20:
		payload, err = encryptChaCha20Poly1305(plain, sym)
	case AlgBlowfish:
		payload, err = encryptBlowfishCBC_HMAC(plain, sym)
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

// DecryptHybrid decrypts hybrid blob produced by EncryptHybrid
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
	case AlgAESGCM:
		return decryptAESGCM(payload, sym)
	case AlgChaCha20:
		return decryptChaCha20Poly1305(payload, sym)
	case AlgBlowfish:
		return decryptBlowfishCBC_HMAC(payload, sym)
	default:
		return nil, ErrUnsupportedAlg
	}
}

// ----------------- Password-mode encryption (contains KDF metadata) -----------------

// password blob format:
// [0x00,0x00][0x02][algCode(1)][kdfCode(1)][paramLen(1)][params...][saltLen(1)][salt][payload...]
//
// For kdfCode:
//  - 0x01 : scrypt        (params length = 0; defaults used)
//  - 0x02 : argon2i       (params length = 9 -> time(4)|memory(4)|threads(1))
//  - 0x03 : argon2d
//  - 0x04 : argon2id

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

// deriveKey using selected KDF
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
		// Use argon2.Key (Argon2i) for Argon2d path for now — argon2d is not separately exposed as convenience.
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

// EncryptWithPassword writes the password-mode blob that embeds KDF choice and params.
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
	case AlgAESGCM:
		payload, err = encryptAESGCM(plain, key)
	case AlgChaCha20:
		payload, err = encryptChaCha20Poly1305(plain, key)
	case AlgBlowfish:
		payload, err = encryptBlowfishCBC_HMAC(plain, key)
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
	// prefix zeros signal password mode
	buf.WriteByte(0)
	buf.WriteByte(0)
	// password marker
	buf.WriteByte(0x02)
	// alg code
	buf.WriteByte(algCode)
	// kdf code
	buf.WriteByte(kdfCode)

	// params: for scrypt paramLen=0 (we use defaults). For argon2 we write 9 bytes: time(4)|memory(4)|threads(1)
	if kdf == KDFScrypt {
		buf.WriteByte(0) // paramLen
	} else {
		// argon2 variants
		buf.WriteByte(9) // paramLen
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

	// salt length + salt
	buf.WriteByte(byte(len(salt)))
	buf.Write(salt)
	// payload
	buf.Write(payload)

	return buf.Bytes(), nil
}

// DecryptWithPassword reads the password blob and derives the key using embedded KDF params
func DecryptWithPassword(blob []byte, password string) ([]byte, error) {
	if len(blob) < 6 {
		return nil, ErrInvalidBlob
	}
	// check prefix and marker
	if blob[0] != 0 || blob[1] != 0 || blob[2] != 0x02 {
		return nil, ErrUnsupportedFormat
	}
	// layout now: [0..2] prefix+marker, [3]=algCode, [4]=kdfCode, [5]=paramLen, [6...params], [..saltLen][salt][payload]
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

	// parse params for argon2 if present
	var aparams *ArgonParams
	if kdfName != KDFScrypt {
		if paramLen != 9 || len(params) != 9 {
			// invalid params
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
	case AlgAESGCM:
		return decryptAESGCM(payload, key)
	case AlgChaCha20:
		return decryptChaCha20Poly1305(payload, key)
	case AlgBlowfish:
		return decryptBlowfishCBC_HMAC(payload, key)
	default:
		return nil, ErrUnsupportedAlg
	}
}

// DecryptBlob detects format and attempts appropriate decrypt:
// - If password provided and blob is password-mode -> DecryptWithPassword
// - If blob is RSA-wrapped -> DecryptHybrid (requires priv)
// - If password omitted & blob password-mode -> returns error requesting password
func DecryptBlob(blob []byte, priv *rsa.PrivateKey, password string) ([]byte, error) {
	if len(blob) < 3 {
		return nil, ErrInvalidBlob
	}
	// password-mode marker check
	if blob[0] == 0 && blob[1] == 0 && blob[2] == 0x02 {
		if password == "" {
			return nil, fmt.Errorf("password required for this blob")
		}
		return DecryptWithPassword(blob, password)
	}

	// Otherwise parse keylen and try RSA hybrid
	keyLen := int(blob[0])<<8 | int(blob[1])
	if keyLen > 0 {
		if priv == nil {
			return nil, fmt.Errorf("private key required to decrypt RSA-wrapped blob")
		}
		return DecryptHybrid(blob, priv)
	}

	return nil, ErrUnsupportedFormat
}

// --- SHA3 helpers (exposed to package users if desired) ---

// SHA3_256 returns SHA3-256 digest of input
func SHA3_256(data []byte) []byte {
	h := sha3.New256()
	h.Write(data)
	return h.Sum(nil)
}
