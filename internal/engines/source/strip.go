package source

// Comment syntaxes supported by the stripper.
type syntax int

const (
	syntaxCLike  syntax = iota // // and /* */ (Java, C, C++, C#, JS, TS, Kotlin, Rust, Swift)
	syntaxPython               // # and string literals, including triple quotes
	syntaxHash                 // # only (shell, Ruby, YAML)
)

// stripComments blanks out comments while keeping string literals, line
// breaks and byte offsets intact, so regex matches map back to real lines and
// commented-out code does not produce findings.
func stripComments(src []byte, s syntax) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	n := len(src)
	blank := func(from, to int) {
		for k := from; k < to && k < n; k++ {
			if out[k] != '\n' {
				out[k] = ' '
			}
		}
	}
	i := 0
	for i < n {
		c := src[i]
		switch {
		case s == syntaxCLike && c == '/' && i+1 < n && src[i+1] == '/':
			j := i
			for j < n && src[j] != '\n' {
				j++
			}
			blank(i, j)
			i = j
		case s == syntaxCLike && c == '/' && i+1 < n && src[i+1] == '*':
			j := i + 2
			for j+1 < n && !(src[j] == '*' && src[j+1] == '/') {
				j++
			}
			j += 2
			blank(i, j)
			i = j
		case (s == syntaxPython || s == syntaxHash) && c == '#':
			j := i
			for j < n && src[j] != '\n' {
				j++
			}
			blank(i, j)
			i = j
		case c == '"' || c == '\'' || (c == '`' && s == syntaxCLike):
			j := skipString(src, i, s)
			if s == syntaxPython && i+2 < n && src[i+1] == c && src[i+2] == c {
				blank(i, j) // docstrings document code; they do not run it
			}
			i = j
		default:
			i++
		}
	}
	return out
}

// skipString returns the index after the string literal starting at i.
func skipString(src []byte, i int, s syntax) int {
	n := len(src)
	q := src[i]
	if s == syntaxPython && i+2 < n && src[i+1] == q && src[i+2] == q {
		j := i + 3
		for j+2 < n && !(src[j] == q && src[j+1] == q && src[j+2] == q) {
			if src[j] == '\\' {
				j++
			}
			j++
		}
		return j + 3
	}
	if s == syntaxCLike && q == '\'' {
		// Character literal or JS string: bounded scan on the same line.
		j := i + 1
		for j < n && src[j] != q && src[j] != '\n' {
			if src[j] == '\\' {
				j++
			}
			j++
		}
		return j + 1
	}
	j := i + 1
	for j < n && src[j] != q {
		if src[j] == '\\' {
			j++
		} else if src[j] == '\n' && q != '`' {
			break
		}
		j++
	}
	return j + 1
}
