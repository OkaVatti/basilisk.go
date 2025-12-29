package encode

import (
	"flag"
	"fmt"
	"os"
)

// CmdEncode implements CLI for standalone encode
func CmdEncode(args []string) {
	fs := flag.NewFlagSet("encode", flag.ExitOnError)
	methods := fs.String("methods", "", "comma-separated methods (required)")
	in := fs.String("in", "", "input string or filename")
	out := fs.String("out", "", "output filename (optional)")
	isFile := fs.Bool("file", false, "treat --in as a filename")
	utf16le := fs.Bool("utf16le", false, "input is UTF-16LE")
	utf16be := fs.Bool("utf16be", false, "input is UTF-16BE")
	rot := fs.Int("n", 13, "rotN amount")
	fs.Parse(args)

	if *methods == "" {
		fmt.Fprintln(os.Stderr, "methods required")
		fs.Usage()
		os.Exit(2)
	}
	if *in == "" {
		fmt.Fprintln(os.Stderr, "input (--in) required")
		fs.Usage()
		os.Exit(2)
	}
	var data []byte
	var err error
	if *isFile {
		data, err = os.ReadFile(*in)
		if err != nil {
			fmt.Fprintln(os.Stderr, "read input file:", err)
			os.Exit(1)
		}
	} else {
		data = []byte(*in)
	}
	te := TUTF8
	if *utf16le {
		te = TUTF16LE
	}
	if *utf16be {
		te = TUTF16BE
	}
	outData, err := ApplyEncodeChain(SplitMethods(*methods), data, te, *rot)
	if err != nil {
		fmt.Fprintln(os.Stderr, "encode chain:", err)
		os.Exit(1)
	}
	if *out != "" {
		if err := os.WriteFile(*out, outData, 0644); err != nil {
			fmt.Fprintln(os.Stderr, "write out:", err)
			os.Exit(1)
		}
	} else {
		os.Stdout.Write(outData)
	}
}

// CmdDecode implements CLI for standalone decode
func CmdDecode(args []string) {
	fs := flag.NewFlagSet("decode", flag.ExitOnError)
	methods := fs.String("methods", "", "comma-separated methods (required)")
	in := fs.String("in", "", "input string or filename")
	out := fs.String("out", "", "output filename (optional)")
	isFile := fs.Bool("file", false, "treat --in as a filename")
	utf16le := fs.Bool("utf16le", false, "output as UTF-16LE")
	utf16be := fs.Bool("utf16be", false, "output as UTF-16BE")
	rot := fs.Int("n", 13, "rotN amount")
	fs.Parse(args)

	if *methods == "" {
		fmt.Fprintln(os.Stderr, "methods required")
		fs.Usage()
		os.Exit(2)
	}
	if *in == "" {
		fmt.Fprintln(os.Stderr, "input (--in) required")
		fs.Usage()
		os.Exit(2)
	}
	var data []byte
	var err error
	if *isFile {
		data, err = os.ReadFile(*in)
		if err != nil {
			fmt.Fprintln(os.Stderr, "read input file:", err)
			os.Exit(1)
		}
	} else {
		data = []byte(*in)
	}
	te := TUTF8
	if *utf16le {
		te = TUTF16LE
	}
	if *utf16be {
		te = TUTF16BE
	}
	outData, err := ApplyDecodeChain(SplitMethods(*methods), data, te, *rot)
	if err != nil {
		fmt.Fprintln(os.Stderr, "decode chain:", err)
		os.Exit(1)
	}
	if *out != "" {
		if err := os.WriteFile(*out, outData, 0644); err != nil {
			fmt.Fprintln(os.Stderr, "write out:", err)
			os.Exit(1)
		}
	} else {
		os.Stdout.Write(outData)
	}
}
