package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"strings"
)

// The safety check runs before anything is compiled. The original GoRemote
// matched submissions against an ontology of known-malicious snippets; the
// playground reads the program's syntax tree instead, so it cannot be fooled
// by renaming a variable or adding whitespace.
//
// The rule is an allowlist: a program may import only standard-library
// packages that cannot reach the file system, the network, other processes or
// raw memory. Everything else is rejected with the reason shown to the user.

const maxSourceBytes = 64 << 10

// allowedImports are the packages a playground program may use.
var allowedImports = map[string]bool{
	"bufio": true, "bytes": true, "cmp": true, "container/heap": true,
	"container/list": true, "container/ring": true, "context": true,
	"crypto/md5": true, "crypto/sha1": true, "crypto/sha256": true, "crypto/sha512": true,
	"encoding/base64": true, "encoding/binary": true, "encoding/csv": true,
	"encoding/hex": true, "encoding/json": true, "errors": true, "fmt": true,
	"hash/crc32": true, "hash/fnv": true, "iter": true, "maps": true, "math": true,
	"math/big": true, "math/bits": true, "math/cmplx": true, "math/rand": true,
	"math/rand/v2": true, "regexp": true, "slices": true, "sort": true,
	"strconv": true, "strings": true, "sync": true, "sync/atomic": true,
	"text/tabwriter": true, "text/template": true, "time": true, "unicode": true,
	"unicode/utf16": true, "unicode/utf8": true,
}

// blockedReasons explains the most common rejected imports in plain words.
var blockedReasons = map[string]string{
	"os":            "reads and writes files and environment variables",
	"os/exec":       "starts other programs, such as a shell",
	"os/signal":     "handles operating-system signals",
	"syscall":       "makes raw system calls",
	"unsafe":        "reads and writes arbitrary memory",
	"net":           "opens network connections",
	"net/http":      "makes or serves HTTP requests",
	"plugin":        "loads compiled code at run time",
	"runtime":       "changes how the Go runtime behaves",
	"runtime/debug": "changes memory and stack limits",
	"io/ioutil":     "reads and writes files",
	"io/fs":         "walks the file system",
	"path/filepath": "walks the file system",
	"embed":         "embeds files from the server into the program",
	"C":             "calls C code through cgo",
}

// Finding is one reason a program was rejected.
type Finding struct {
	Line   int    `json:"line"`
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
}

// CheckResult is what the safety check returns to the client.
type CheckResult struct {
	OK       bool      `json:"ok"`
	Findings []Finding `json:"findings"`
	Imports  []string  `json:"imports"`
}

func checkSource(src string) CheckResult {
	res := CheckResult{OK: true, Findings: []Finding{}, Imports: []string{}}
	reject := func(line int, rule, detail string) {
		res.OK = false
		res.Findings = append(res.Findings, Finding{Line: line, Rule: rule, Detail: detail})
	}

	if len(src) > maxSourceBytes {
		reject(0, "size", fmt.Sprintf("programs are limited to %d KB", maxSourceBytes>>10))
		return res
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", src, parser.ParseComments|parser.AllErrors)
	if err != nil {
		// Syntax errors are not a safety problem; the compiler reports them
		// with better messages, so let the build step show them.
		if file == nil {
			reject(0, "syntax", err.Error())
		}
		return res
	}

	if file.Name.Name != "main" {
		reject(fset.Position(file.Name.Pos()).Line, "package", "the program must be in package main")
	}

	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		line := fset.Position(imp.Pos()).Line
		res.Imports = append(res.Imports, path)
		if allowedImports[path] {
			continue
		}
		reason, known := blockedReasons[path]
		if !known {
			if strings.Contains(path, ".") {
				reason = "third-party modules are not available in the playground"
			} else {
				reason = "this package is not on the playground's allowlist"
			}
		}
		reject(line, "import "+strconv.Quote(path), reason)
	}

	// Compiler directives can bypass the import rules (linkname reaches
	// unexported runtime functions; cgo and embed pull in outside code).
	for _, group := range file.Comments {
		for _, c := range group.List {
			text := strings.TrimSpace(c.Text)
			for _, d := range []string{"//go:linkname", "//go:embed", "//go:cgo_", "//go:wasmimport", "//export"} {
				if strings.HasPrefix(text, d) {
					reject(fset.Position(c.Pos()).Line, "directive "+d, "compiler directives that reach outside the program are not allowed")
				}
			}
		}
	}

	if hasMain := hasFunc(file, "main"); !hasMain && file.Name.Name == "main" {
		reject(0, "main", "the program needs a func main()")
	}

	sort.Strings(res.Imports)
	return res
}

func hasFunc(file *ast.File, name string) bool {
	for _, d := range file.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == name {
			return true
		}
	}
	return false
}
