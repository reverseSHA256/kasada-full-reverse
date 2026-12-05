package vm

import (
	"fmt"
	"regexp"
	"strconv"
)

// p.js (twitch, j-1.2.937, 2026-10-26) packs its program as
// `var F="<digits>";var O="length";var t=A(F,"<alphabet>",<base>)` and pulls
// the string table out of it with
// `y=t[c+L.indexOf(".")]^H; K=t.splice(y,t[y+1]+2); P.x=U(K,...)`, where
// c=t.length, L is random lowercase (indexOf(".") is -1) and H=c+4. The build
// string `j-1.2.x` sits in that table; the page asks /fp for it.
var livePJSProgram = regexp.MustCompile(
	`var ([A-Za-z_$][\w$]*)="([^"]*)";var [A-Za-z_$][\w$]*="length";var [A-Za-z_$][\w$]*=[A-Za-z_$][\w$]*\(([A-Za-z_$][\w$]*),"([^"]*)",(\d+)\)`)

var livePJSVersion = regexp.MustCompile(`j-\d+\.\d+\.\d+`)

// LivePJSStringTable decodes p.js's string table.
func LivePJSStringTable(source string) (string, error) {
	m := livePJSProgram.FindStringSubmatch(source)
	if m == nil || m[1] != m[3] {
		return "", fmt.Errorf("p.js program declaration not found")
	}
	base, err := strconv.Atoi(m[5])
	if err != nil {
		return "", err
	}
	words, err := decodeLiveRadix(m[2], m[4], base)
	if err != nil {
		return "", err
	}
	c := int64(len(words))
	if c == 0 {
		return "", fmt.Errorf("p.js program is empty")
	}
	y := words[c-1] ^ (c + 4)
	if y < 0 || y+1 >= c {
		return "", fmt.Errorf("p.js string table offset %d out of range", y)
	}
	n := words[y+1]
	if n < 0 || y+2+n > c {
		return "", fmt.Errorf("p.js string table length %d out of range", n)
	}
	units := make([]uint16, 0, n)
	for _, p := range words[y+2 : y+2+n] {
		units = append(units, uint16(p&4294967232|p*41&63))
	}
	return UTF16String(units), nil
}

// LivePJSVersion returns the build p.js will request from /fp.
func LivePJSVersion(source string) (string, error) {
	table, err := LivePJSStringTable(source)
	if err != nil {
		return "", err
	}
	found := livePJSVersion.FindAllString(table, -1)
	if len(found) != 1 {
		return "", fmt.Errorf("p.js string table holds %d build strings, want 1", len(found))
	}
	return found[0], nil
}
