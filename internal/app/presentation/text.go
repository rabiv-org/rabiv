package presentation

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// SafeText bounds scanning and retained bytes, removing terminal sequences and
// bidi/control characters. Only display data is changed, never evidence.
func SafeText(s string, limit int) (string, bool) {
	if limit <= 0 {
		return "", s != ""
	}
	end := min(len(s), limit*8+32)
	var b strings.Builder
	b.Grow(min(limit, len(s)))
	i := 0
	for i < end {
		if s[i] == 0x1b {
			i = skipEscape(s, i, end)
			continue
		}
		if end < len(s) && !utf8.FullRuneInString(s[i:end]) {
			return b.String(), true
		}
		r, n := utf8.DecodeRuneInString(s[i:end])
		i += n
		if isBidiControl(r) {
			continue
		}
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > limit {
			return b.String(), true
		}
		b.WriteRune(r)
	}
	return b.String(), i < len(s)
}

func isBidiControl(r rune) bool {
	return r == 0x061c || r >= 0x200e && r <= 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
}

func skipEscape(s string, i, end int) int {
	i++
	if i == end {
		return i
	}
	kind := s[i]
	i++
	if kind != '[' && kind != ']' && kind != 'P' && kind != '^' && kind != '_' {
		return i
	}
	if kind != '[' {
		return skipControlString(s, i, end)
	}
	for i < end {
		c := s[i]
		i++
		if c >= 0x40 && c <= 0x7e {
			break
		}
	}
	return i
}

func skipControlString(s string, i, end int) int {
	for i < end {
		c := s[i]
		i++
		if c == 7 {
			break
		}
		if c == 0x1b && i < end && s[i] == '\\' {
			i++
			break
		}
	}
	return i
}
