// Package vm statically decodes the VM shipped in source.
package vm

import (
	"fmt"
	"regexp"
	"strings"
)

type Handler struct {
	Opcode int      `json:"opcode"`
	Name   string   `json:"name"`
	Reads  []string `json:"reads"`
	Store  bool     `json:"store"`
	Source string   `json:"source"`
}

var names = strings.Fields(`prop_get set_finally_addr div xor set_catch_addr scope_store_callee call2 ne in bitor scope_decl new_array lt gt restore_try_state lt2 typeof div2 end_finally scope_init new_obj sub mul strict_ne strict_ne2 mod xor2 add scope_chain_set call3 strict_eq ne2 bitand mul2 save_try_state bitnot load_promise prop_set bitor2 window_get bitor3 add2 store_exception add3 gte delete in2 ushr lnot empty_array mod2 construct move shl to_number call scope_chain_get gt2 add4 create_closure div3 sub2 new_regexp sub3 eq return call1 return_undefined instanceof call0 get_exception load_regenerator halt strict_eq2 jump shl2 bitand2 gte2 lte eq2 clear_exception load_this strict_ne3 cond_jump strict_eq3 throw cond_jump2`)
var readCall = regexp.MustCompile(`\b([eo])\(n\)`)

// ExtractHandlers matches the supplied VM's function array, respecting quoted
// strings and comments. This is intentionally specific to this VM version,
// rather than a general JavaScript parser (Webcrack/REA handle that layer).
func ExtractHandlers(source string) ([]string, error) {
	anchor := strings.Index(source, "u=new Proxy([")
	if anchor < 0 {
		return nil, fmt.Errorf("VM dispatch array u=new Proxy([ not found")
	}
	p := anchor + len("u=new Proxy([")
	var out []string
	for {
		for p < len(source) && strings.ContainsRune(" \r\n\t,", rune(source[p])) {
			p++
		}
		if p >= len(source) {
			return nil, fmt.Errorf("unterminated dispatch array")
		}
		if source[p] == ']' {
			return out, nil
		}
		if !strings.HasPrefix(source[p:], "function(") {
			return nil, fmt.Errorf("unexpected handler syntax at %d", p)
		}
		start := p
		body := strings.IndexByte(source[p:], '{')
		if body < 0 {
			return nil, fmt.Errorf("handler %d missing body", len(out))
		}
		p += body
		depth := 0
		for ; p < len(source); p++ {
			c := source[p]
			if c == '\'' || c == '"' || c == '`' {
				quote := c
				closed := false
				for p++; p < len(source); p++ {
					if source[p] == '\\' {
						p++
						continue
					}
					if source[p] == quote {
						closed = true
						break
					}
				}
				if !closed {
					return nil, fmt.Errorf("unterminated handler string")
				}
				continue
			}
			if c == '/' && p+1 < len(source) {
				if source[p+1] == '/' {
					for p < len(source) && source[p] != '\n' {
						p++
					}
					continue
				}
				if source[p+1] == '*' {
					end := strings.Index(source[p+2:], "*/")
					if end < 0 {
						return nil, fmt.Errorf("unterminated handler comment")
					}
					p += end + 3
					continue
				}
			}
			if c == '{' {
				depth++
			}
			if c == '}' {
				depth--
				if depth == 0 {
					p++
					break
				}
			}
		}
		if depth != 0 {
			return nil, fmt.Errorf("unbalanced handler %d", len(out))
		}
		out = append(out, source[start:p])
	}
}

func BuildHandlers(source string, expected []string) ([]Handler, error) {
	raw, err := ExtractHandlers(source)
	if err != nil {
		return nil, err
	}
	if len(raw) != 87 || len(expected) != 87 {
		return nil, fmt.Errorf("expected 87 handlers, source=%d reference=%d", len(raw), len(expected))
	}
	result := make([]Handler, len(raw))
	for i, body := range raw {
		if body != expected[i] {
			return nil, fmt.Errorf("handler %d differs from handlers.json; review VM version before decoding", i)
		}
		h := Handler{Opcode: i, Name: names[i], Source: body, Store: strings.Contains(body, "a(n,")}
		for _, m := range readCall.FindAllStringSubmatch(body, -1) {
			kind := "value"
			if m[1] == "o" {
				kind = "register"
			}
			h.Reads = append(h.Reads, kind)
		}
		// The two syntactic target reads are mutually exclusive. Both execute
		// at the SAME operand location; counting all three desynchronizes PC.
		if i == 83 || i == 86 {
			h.Reads = h.Reads[:2]
		}
		result[i] = h
	}
	return result, nil
}

// PJSOpcodeNames returns the p.js opcode names, indexed by opcode. The live
// ips.js builds ship a larger pool of superinstruction handlers with no names
// of their own (see ExtractLiveScript's note), so naming those requires
// matching their decoded bodies against these. Callers outside this package
// need the table to do that, hence the accessor; the slice is copied so the
// table itself stays immutable.
func PJSOpcodeNames() []string {
	return append([]string(nil), names...)
}
