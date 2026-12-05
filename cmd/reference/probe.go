package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// probe emits a self-contained reference experiment for Node or Frida's JS
// runtime. The tested decoder and handler bodies come from the input artifact.
// Production analysis and orchestration stay in Go.
func probe(image *vm.Image, dir string, out io.Writer) error {
	source, err := os.ReadFile(filepath.Join(dir, "vm_section.js"))
	if err != nil {
		return err
	}
	s := string(source)
	start := strings.Index(s, "var g=function(")
	if start < 0 {
		return fmt.Errorf("original operand decoder not found")
	}
	end := strings.Index(s[start:], ";var y=")
	if end < 0 {
		return fmt.Errorf("original operand decoder terminator not found")
	}
	decoder := s[start:start+end] + ";"
	handlers := make([]string, len(image.Handlers))
	for j, h := range image.Handlers {
		handlers[j] = h.Source
	}
	_, err = fmt.Fprintf(out, `(function(){
"use strict";
%s
const handlers = [%s];
let t = [];
const y = [4,40,30,16,20,26], P = {Q:"",g:function(length,offset){return this.Q.slice(offset,offset+length)}};
function G(e){return g(t,e.o,y,P)}
function j(e){return e.o[t[e.o[0]++]>>5]}
function F(e,n){e.o[t[e.o[0]++]>>5]=n}
function s(e){return e.o[1]}
const cases = [
 {name:"mixed_value_then_register",words:[3,9,128,160],pc:4,dest:5,value:3},
 {name:"conditional_true",words:[83,20,15],pc:7},
 {name:"conditional_false",words:[83,16,15],pc:3},
 {name:"inverse_true",words:[86,20,15],pc:3},
 {name:"inverse_false",words:[86,16,15],pc:7},
 {name:"scope_chain_read",words:[56,3,160],pc:3,dest:5,value:42},
 {name:"native_method_no_dest",words:[55,26,192,224],pc:4,dest:2,value:12}
];
const results = [];
for(const c of cases){
 t=c.words;
 const frame={o:[1,{s:[undefined,42]},undefined],n:undefined};
 frame.o[4]=7;
 frame.o[6]=function(x){return x*2};frame.o[7]=[6];
 handlers[t[0]](frame,G,F,s,[{},[]],[function(){},function(){},function(){},function(){},"metadata",j]);
 const actual={pc:frame.o[0],value:c.dest===undefined?undefined:frame.o[c.dest]};
 const passed=actual.pc===c.pc&&(c.dest===undefined||actual.value===c.value);
 results.push({name:c.name,passed:passed,actual:actual,expected:{pc:c.pc,value:c.value}});
}
const report={reference:"original vm_section.js g() and handler functions",cases:results,passed:results.every(x=>x.passed)};
console.log(JSON.stringify(report));
if(typeof send==="function")send(report);
if(!report.passed)throw new Error("VM reference probe failed");
return report;
})();
`, decoder, strings.Join(handlers, ","))
	return err
}
