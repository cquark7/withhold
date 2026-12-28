package main

import (
	"io"
	"os"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/cquark7/withhold/internal/inspect"
)

// styleIsTerminal is a test hook over inspect.IsTerminal.
var styleIsTerminal = inspect.IsTerminal

// styler wraps text in standard 16-color ANSI SGR sequences when color is
// enabled and returns plain text otherwise.
type styler struct {
	color bool
}

// styleFor returns a styler configured for writer w and environment getenv.
// Precedence follows no-color.org and clig.dev conventions:
//  1. NO_COLOR (non-empty) always disables color.
//  2. FORCE_COLOR / CLICOLOR_FORCE (non-empty and not "0") enables color.
//  3. CLICOLOR=0 or TERM=dumb (or empty TERM on non-Windows) disables color.
//  4. Otherwise color is enabled only when w is an interactive terminal file
//     supporting ANSI escape sequences.
func styleFor(w io.Writer, getenv func(string) string) styler {
	if getenv == nil {
		getenv = os.Getenv
	}
	if getenv("NO_COLOR") != "" {
		return styler{}
	}
	if force := getenv("FORCE_COLOR"); force != "" && force != "0" {
		return forcedStyler(w)
	}
	if force := getenv("CLICOLOR_FORCE"); force != "" && force != "0" {
		return forcedStyler(w)
	}
	if getenv("CLICOLOR") == "0" {
		return styler{}
	}
	term := strings.TrimSpace(getenv("TERM"))
	if term == "dumb" {
		return styler{}
	}
	if runtime.GOOS != "windows" && term == "" {
		return styler{}
	}
	f, ok := w.(*os.File)
	if !ok || f == nil || !styleIsTerminal(f) {
		return styler{}
	}
	return styler{color: supportsANSI(f)}
}

// forcedStyler enables color for any writer, but on a real terminal still
// requires ANSI support so legacy Windows consoles do not receive raw escapes.
func forcedStyler(w io.Writer) styler {
	if f, ok := w.(*os.File); ok && f != nil && styleIsTerminal(f) {
		return styler{color: supportsANSI(f)}
	}
	return styler{color: true}
}

func (s styler) wrap(code, text string) string {
	if !s.color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s styler) header(text string) string { return s.wrap("1;32", text) }
func (s styler) cmd(text string) string    { return s.wrap("1;36", text) }
func (s styler) arg(text string) string    { return s.wrap("36", text) }
func (s styler) bold(text string) string   { return s.wrap("1", text) }
func (s styler) dim(text string) string    { return s.wrap("2", text) }
func (s styler) ok(text string) string     { return s.wrap("1;32", text) }
func (s styler) warn(text string) string   { return s.wrap("1;33", text) }
func (s styler) err(text string) string    { return s.wrap("1;31", text) }

// padRight appends spaces to styled so its visible column width reaches target.
func padRight(styled string, visibleWidth, targetWidth int) string {
	if visibleWidth >= targetWidth {
		return styled
	}
	return styled + strings.Repeat(" ", targetWidth-visibleWidth)
}

type styledCell struct {
	plain  string
	styled string
}

func cell(plain, styled string) styledCell {
	return styledCell{plain: plain, styled: styled}
}

func plainCell(text string) styledCell {
	return styledCell{plain: text, styled: text}
}

// writeAlignedRows writes rows with plain-width column alignment so ANSI escape
// sequences never skew padding. Only cells followed by another cell on the same
// row contribute to column width and receive gap padding, matching tabwriter.
func writeAlignedRows(w io.Writer, indent string, gap int, rows [][]styledCell) {
	maxCols := 0
	for _, row := range rows {
		if n := len(row) - 1; n > maxCols {
			maxCols = n
		}
	}
	widths := make([]int, maxCols)
	for _, row := range rows {
		for c := 0; c < len(row)-1; c++ {
			if n := utf8.RuneCountInString(row[c].plain); n > widths[c] {
				widths[c] = n
			}
		}
	}
	for _, row := range rows {
		if len(row) == 0 {
			continue
		}
		_, _ = io.WriteString(w, indent)
		for c, item := range row {
			if c < len(row)-1 {
				_, _ = io.WriteString(w, padRight(item.styled, utf8.RuneCountInString(item.plain), widths[c]+gap))
			} else {
				_, _ = io.WriteString(w, item.styled)
			}
		}
		_, _ = io.WriteString(w, "\n")
	}
}
