package main

// V8 error stacks for the live VM (2026-10-26).
//
// MEASURED by bisecting rows through the split proxy (remaining.md §11.73d):
// real Chrome's /tl body carries two `Function.prototype.toString` TypeErrors
// WITH their V8 stacks, and swapping in our header-only versions alone turns a
// passing Chrome body into a rejected one. Chrome's 10 frames are the original
// program's own JS call stack:
//
//	at toString (<anonymous>)                          native, receiver-named
//	at eval (eval at <anonymous> (eval at N (URL:1:C)), <anonymous>:3:29)  Function(...) probe
//	at eval (eval at N (URL:1:C), <anonymous>:3:290)   handler call site (l.apply)
//	at m (URL:5:116)                                   dispatch loop
//	at eval (eval at N (URL:1:C), <anonymous>:3:254)   VM-closure wrapper b(f)
//	...
//
// Handlers are built by `new Function(r+body+"}")` inside N, so V8 reports
// line 3 (after "(function anonymous(\n) {\n") and the column of the call in
// "return function(...){...}". Every number here is read from the delivery.

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveV8StackSite struct {
	url, n, m         string
	nCol, mLine, mCol int
	wrapperCol        int
	handlerCol        map[string]int
}

func liveUTF16Len(s string) int { return len(utf16.Encode([]rune(s))) }

var (
	liveV8Dispatch   = regexp.MustCompile(`function ([\w$]+)\(e\)\{var [\w$]+=\[`)
	liveV8HandlerRun = regexp.MustCompile(`try\{var [\w$]+=([\w$]+)\(`)
	liveV8Wrapper    = regexp.MustCompile(`,([\w$]+)\(([\w$]+)\),([\w$]+)\.r\[2\]`)
	liveV8ZeroArg    = regexp.MustCompile(`([\w$]+)\(\)`)
)

func liveV8StackSiteFor(source, url string) (*liveV8StackSite, error) {
	lines := strings.Split(source, "\n")
	site := &liveV8StackSite{url: url, handlerCol: map[string]int{}}
	first := lines[0]
	at := strings.Index(first, "new Function(")
	if at < 0 {
		return nil, fmt.Errorf("no new Function in line 1")
	}
	site.nCol = liveUTF16Len(first[:at]) + 1
	decl := strings.LastIndex(first[:at], "=function(")
	if decl < 0 {
		return nil, fmt.Errorf("no handler factory declaration")
	}
	start := strings.LastIndexAny(first[:decl], " ;,{")
	site.n = strings.TrimPrefix(first[start+1:decl], "var ")
	for i, line := range lines {
		if m := liveV8Dispatch.FindStringSubmatch(line); m != nil {
			site.m = m[1]
			run := liveV8HandlerRun.FindStringSubmatchIndex(line)
			if run == nil {
				return nil, fmt.Errorf("dispatch loop has no handler call")
			}
			site.mLine, site.mCol = i+1, liveUTF16Len(line[:run[2]])+1
		}
	}
	if site.m == "" {
		return nil, fmt.Errorf("no dispatch loop")
	}
	return site, nil
}

// col is the V8 column of a handler's outbound call: the last `.apply(`
// (member name), else the last zero-argument call.
func (s *liveV8StackSite) col(handler string) int {
	if c, ok := s.handlerCol[handler]; ok {
		return c
	}
	line := "return " + handler
	c := 0
	if i := strings.LastIndex(line, ".apply("); i >= 0 {
		c = i + 2
	} else if all := liveV8ZeroArg.FindAllStringIndex(line, -1); len(all) > 0 {
		c = all[len(all)-1][0] + 1
	}
	if m := liveV8Wrapper.FindStringSubmatchIndex(line); m != nil && s.wrapperCol == 0 {
		s.wrapperCol = m[2] + 1
	}
	s.handlerCol[handler] = c
	return c
}

func (s *liveV8StackSite) evalAtN() string {
	return fmt.Sprintf("eval at %s (%s:1:%d)", s.n, s.url, s.nCol)
}

// columnBase is how far into the running script our copy of the source starts,
// in UTF-16 units: non-zero only for an inline delivery, where the bootstrap
// prefix V8 still counts was stripped before we saw the source.
func installLiveV8Stack(r *vm.LiveCoreRealm, k *vm.LiveKernel, source, url string, handlers []string, columnBase int) error {
	site, err := liveV8StackSiteFor(source, url)
	if err != nil {
		return err
	}
	site.nCol += columnBase
	for _, h := range handlers {
		site.col(h)
	}
	r.DynamicFrame = func(body string) string {
		c := strings.LastIndex(body, ".call(")
		return fmt.Sprintf("eval (eval at <anonymous> (%s), <anonymous>:3:%d)", site.evalAtN(), c+2)
	}
	r.StackFrames = func(top string) []string {
		frames := []string{}
		if top != "" {
			frames = append(frames, top+" (<anonymous>)")
		}
		for i := len(r.NativeFrames) - 1; i >= 0; i-- {
			frames = append(frames, r.NativeFrames[i])
		}
		handlers := k.ActiveHandlers()
		for j := len(handlers) - 1; j >= 0; j-- {
			frames = append(frames, fmt.Sprintf("eval (%s, <anonymous>:3:%d)", site.evalAtN(), site.col(handlers[j])),
				fmt.Sprintf("%s (%s:%d:%d)", site.m, url, site.mLine, site.mCol))
			if j > 0 && site.wrapperCol > 0 {
				frames = append(frames, fmt.Sprintf("eval (%s, <anonymous>:3:%d)", site.evalAtN(), site.wrapperCol))
			}
		}
		if len(frames) > 10 {
			frames = frames[:10]
		}
		return frames
	}
	return nil
}
