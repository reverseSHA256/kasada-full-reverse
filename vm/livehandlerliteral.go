package vm

import (
	"encoding/json"
	"regexp"
)

// These complete, observed handler grammars vary only a literal data string.
// They do not interpret that string as code, a command, or a property path.
// Reject non-ASCII results rather than change unpaired-surrogate semantics.
const liveHandlerLiteralToken = `("(?:\\.|[^"\\])*")`

var liveLiteralPropertyShape = regexp.MustCompile(`^function\(n,e,a,v,i,o\)\{var v=` + liveHandlerLiteralToken + `,i=e\(n\);a\(n,i\[v\]\)\}$`)
var liveLiteralPrefixShape = regexp.MustCompile(`^function\(n,e,a,v,i,o\)\{var v=` + liveHandlerLiteralToken + `;a\(n,v\+e\(n\)\+e\(n\)\+e\(n\)\)\}$`)
var liveLiteralRecordShape = regexp.MustCompile(`^function\(n,e,a,v,i,o\)\{var i=` + liveHandlerLiteralToken + `;n.R\[0\]=e\(n\);var o=v\(n\),r=e\(n\);a\(n,\{l:i,X:r,O:o\}\)\}$`)

func liveHandlerLiteral(source string, shape *regexp.Regexp) (string, bool) {
	match := shape.FindStringSubmatch(source)
	if match == nil {
		return "", false
	}
	var literal string
	if json.Unmarshal([]byte(match[1]), &literal) != nil {
		return "", false
	}
	for _, unit := range literal {
		if unit > 127 {
			return "", false
		}
	}
	return literal, true
}
