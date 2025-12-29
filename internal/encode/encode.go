package encode

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/ascii85"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// TextEnc indicates text encoding mode.
type TextEnc int

const (
	TUTF8 TextEnc = iota
	TUTF16LE
	TUTF16BE
)

// Helper: convert bytes to runes for text-aware transforms
func bytesToRunes(b []byte, te TextEnc) ([]rune, error) {
	switch te {
	case TUTF8:
		var out []rune
		for len(b) > 0 {
			r, size := utf8.DecodeRune(b)
			if r == utf8.RuneError && size == 1 {
				out = append(out, '\uFFFD')
				b = b[size:]
				continue
			}
			out = append(out, r)
			b = b[size:]
		}
		return out, nil
	case TUTF16LE:
		if len(b)%2 != 0 {
			b = append(b, 0)
		}
		u16 := make([]uint16, 0, len(b)/2)
		for i := 0; i < len(b); i += 2 {
			u16 = append(u16, uint16(b[i])|uint16(b[i+1])<<8)
		}
		return utf16.Decode(u16), nil
	case TUTF16BE:
		if len(b)%2 != 0 {
			b = append([]byte{0}, b...)
		}
		u16 := make([]uint16, 0, len(b)/2)
		for i := 0; i < len(b); i += 2 {
			u16 = append(u16, uint16(b[i+1])|uint16(b[i])<<8)
		}
		return utf16.Decode(u16), nil
	default:
		return nil, fmt.Errorf("unsupported text encoding")
	}
}

// Helper: convert runes back to bytes
func runesToBytes(rs []rune, te TextEnc) []byte {
	switch te {
	case TUTF8:
		var buf bytes.Buffer
		for _, r := range rs {
			var tmp [utf8.UTFMax]byte
			n := utf8.EncodeRune(tmp[:], r)
			buf.Write(tmp[:n])
		}
		return buf.Bytes()
	case TUTF16LE:
		u16 := utf16.Encode(rs)
		out := make([]byte, 0, 2*len(u16))
		for _, v := range u16 {
			out = append(out, byte(v&0xff), byte(v>>8))
		}
		return out
	case TUTF16BE:
		u16 := utf16.Encode(rs)
		out := make([]byte, 0, 2*len(u16))
		for _, v := range u16 {
			out = append(out, byte(v>>8), byte(v&0xff))
		}
		return out
	default:
		return nil
	}
}

// --- rotN for ASCII letters only ---
func rotRunes(rs []rune, n int) []rune {
	out := make([]rune, len(rs))
	for i, r := range rs {
		if r >= 'a' && r <= 'z' {
			out[i] = rune(((int(r-'a')+n)%26+26)%26 + 'a')
		} else if r >= 'A' && r <= 'Z' {
			out[i] = rune(((int(r-'A')+n)%26+26)%26 + 'A')
		} else {
			out[i] = r
		}
	}
	return out
}

// l33t maps (single-character reversible)
var l33tEncode = map[rune]string{
	'a': "4", 'A': "4",
	'e': "3", 'E': "3",
	'i': "1", 'I': "1",
	'o': "0", 'O': "0",
	's': "5", 'S': "5",
	't': "7", 'T': "7",
	'b': "8", 'B': "8",
	'g': "9", 'G': "9",
	'l': "|", 'L': "|",
	'c': "(", 'C': "(",
}
var l33tDecode = map[string]rune{
	"4": 'a',
	"3": 'e',
	"1": 'i',
	"0": 'o',
	"5": 's',
	"7": 't',
	"8": 'b',
	"9": 'g',
	"|": 'l',
	"(": 'c',
}

// hexedec symbol map
var hexDecEnc = map[byte]byte{
	'a': '@', 'b': '8', 'c': '<', 'd': ')', 'e': '3', 'f': '#',
	'A': '@', 'B': '8', 'C': '<', 'D': ')', 'E': '3', 'F': '#',
}
var hexDecDec = map[byte]byte{
	'@': 'a', '8': 'b', '<': 'c', ')': 'd', '3': 'e', '#': 'f',
}

// octet helpers: space-separated 3-digit octal values
func encodeOctet(b []byte) string {
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%03o", v)
	}
	return strings.Join(parts, " ")
}
func decodeOctet(s string) ([]byte, error) {
	f := strings.Fields(s)
	out := make([]byte, 0, len(f))
	for _, p := range f {
		v, err := strconv.ParseUint(p, 8, 8)
		if err != nil {
			return nil, err
		}
		out = append(out, byte(v))
	}
	return out, nil
}

// ascii85 wrappers
func encodeAscii85(b []byte) string {
	dst := make([]byte, ascii85.MaxEncodedLen(len(b)))
	n := ascii85.Encode(dst, b)
	return string(dst[:n])
}
func decodeAscii85(s string) ([]byte, error) {
	dst := make([]byte, len(s))
	n, _, err := ascii85.Decode(dst, []byte(s), true)
	if err != nil {
		return nil, err
	}
	return dst[:n], nil
}

// gzip / zlib helpers
func encodeGzip(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(b); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
func decodeGzip(b []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func encodeZlib(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
func decodeZlib(b []byte) ([]byte, error) {
	r, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// URL and HTML encoding helpers
func encodeURL(b []byte) []byte {
	return []byte(url.QueryEscape(string(b)))
}
func decodeURL(b []byte) ([]byte, error) {
	s, err := url.QueryUnescape(string(b))
	if err != nil {
		return nil, err
	}
	return []byte(s), nil
}
func encodeHTML(b []byte) []byte {
	return []byte(html.EscapeString(string(b)))
}
func decodeHTML(b []byte) []byte {
	return []byte(html.UnescapeString(string(b)))
}

// IsTextOnlyMethod reports whether a method should be used with --text
func IsTextOnlyMethod(m string) bool {
	m = strings.ToLower(strings.TrimSpace(m))
	switch m {
	case "rot", "rot13", "rotn", "l33t", "leet", "html", "url":
		return true
	default:
		return false
	}
}

// PrintMethods prints the supported methods (used by main)
func PrintMethods() {
	fmt.Println("Supported methods (can chain comma-separated):")
	fmt.Println("  base64, base64url, base32, hex, hexedec, octet,")
	fmt.Println("  rot, rotn, l33t, ascii85, ascii85raw,")
	fmt.Println("  gzip, zlib, url, html, identity")
	fmt.Println("Text encodings supported: UTF-8 (default), --utf16le, --utf16be")
}

// SplitMethods splits comma-separated method specification.
func SplitMethods(spec string) []string {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	parts := strings.Split(spec, ",")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ApplyEncodeChain and ApplyDecodeChain updated to include new methods
func ApplyEncodeChain(methods []string, input []byte, te TextEnc, rotN int) ([]byte, error) {
	data := input
	var err error
	for _, mm := range methods {
		m := strings.ToLower(strings.TrimSpace(mm))
		switch m {
		case "base64":
			data = []byte(base64.StdEncoding.EncodeToString(data))
		case "base64url":
			data = []byte(base64.RawURLEncoding.EncodeToString(data))
		case "base32":
			data = []byte(base32.StdEncoding.EncodeToString(data))
		case "hex", "hexadecimal":
			data = []byte(hex.EncodeToString(data))
		case "hexedec", "hexedecimal":
			h := hex.EncodeToString(data)
			b := []byte(h)
			for i := 0; i < len(b); i++ {
				if r, ok := hexDecEnc[b[i]]; ok {
					b[i] = r
				}
			}
			data = b
		case "octet", "octadecimal", "octal":
			data = []byte(encodeOctet(data))
		case "rot", "rot13":
			rs, err := bytesToRunes(data, te)
			if err != nil {
				return nil, err
			}
			n := rotN
			if n == 0 {
				n = 13
			}
			data = runesToBytes(rotRunes(rs, n), te)
		case "rotn":
			rs, err := bytesToRunes(data, te)
			if err != nil {
				return nil, err
			}
			data = runesToBytes(rotRunes(rs, rotN), te)
		case "l33t", "leet":
			rs, err := bytesToRunes(data, te)
			if err != nil {
				return nil, err
			}
			var buf bytes.Buffer
			for _, r := range rs {
				if s, ok := l33tEncode[r]; ok {
					buf.WriteString(s)
				} else {
					var tmp [utf8.UTFMax]byte
					n := utf8.EncodeRune(tmp[:], r)
					buf.Write(tmp[:n])
				}
			}
			data = buf.Bytes()
		case "ascii85":
			data = []byte(encodeAscii85(data))
		case "ascii85raw":
			data = []byte(encodeAscii85(data)) // alias
		case "gzip":
			data, err = encodeGzip(data)
			if err != nil {
				return nil, err
			}
		case "zlib":
			data, err = encodeZlib(data)
			if err != nil {
				return nil, err
			}
		case "url":
			data = encodeURL(data)
		case "html":
			data = encodeHTML(data)
		case "identity", "raw":
			// no-op
		default:
			return nil, fmt.Errorf("unknown encode method: %s", m)
		}
	}
	return data, nil
}

func ApplyDecodeChain(methods []string, input []byte, te TextEnc, rotN int) ([]byte, error) {
	data := input
	var err error
	for i := len(methods) - 1; i >= 0; i-- {
		m := strings.ToLower(strings.TrimSpace(methods[i]))
		switch m {
		case "base64":
			out, err := base64.StdEncoding.DecodeString(string(data))
			if err != nil {
				return nil, err
			}
			data = out
		case "base64url":
			out, err := base64.RawURLEncoding.DecodeString(string(data))
			if err != nil {
				return nil, err
			}
			data = out
		case "base32":
			out, err := base32.StdEncoding.DecodeString(string(data))
			if err != nil {
				return nil, err
			}
			data = out
		case "hex", "hexadecimal":
			out, err := hex.DecodeString(string(data))
			if err != nil {
				return nil, err
			}
			data = out
		case "hexedec", "hexedecimal":
			b := []byte(data)
			for j := 0; j < len(b); j++ {
				if r, ok := hexDecDec[b[j]]; ok {
					b[j] = r
				}
			}
			out, err := hex.DecodeString(string(b))
			if err != nil {
				return nil, err
			}
			data = out
		case "octet", "octadecimal", "octal":
			out, err := decodeOctet(string(data))
			if err != nil {
				return nil, err
			}
			data = out
		case "rot", "rot13":
			rs, err := bytesToRunes(data, te)
			if err != nil {
				return nil, err
			}
			n := rotN
			if n == 0 {
				n = 13
			}
			data = runesToBytes(rotRunes(rs, -n), te)
		case "rotn":
			rs, err := bytesToRunes(data, te)
			if err != nil {
				return nil, err
			}
			data = runesToBytes(rotRunes(rs, -rotN), te)
		case "l33t", "leet":
			var outRunes []rune
			for i := 0; i < len(data); {
				s := string(data[i])
				if r, ok := l33tDecode[s]; ok {
					outRunes = append(outRunes, r)
					i++
					continue
				}
				ru, size := utf8.DecodeRune(data[i:])
				if ru == utf8.RuneError && size == 1 {
					outRunes = append(outRunes, '\uFFFD')
					i++
				} else {
					outRunes = append(outRunes, ru)
					i += size
				}
			}
			data = runesToBytes(outRunes, te)
		case "ascii85", "ascii85raw":
			out, err := decodeAscii85(string(data))
			if err != nil {
				return nil, err
			}
			data = out
		case "gzip":
			data, err = decodeGzip(data)
			if err != nil {
				return nil, err
			}
		case "zlib":
			data, err = decodeZlib(data)
			if err != nil {
				return nil, err
			}
		case "url":
			out, err := decodeURL(data)
			if err != nil {
				return nil, err
			}
			data = out
		case "html":
			data = decodeHTML(data)
		case "identity", "raw":
			// no-op
		default:
			return nil, fmt.Errorf("unknown decode method: %s", m)
		}
	}
	return data, nil
}
