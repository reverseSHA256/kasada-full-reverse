package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// bootstrapProbe emits a script that runs the ORIGINAL p.js decoder A(), the
// string-table splice and the operand decoder g() unchanged, then reports the
// bootstrap values and constant locations for comparison with Go.
func bootstrapProbe(dir string, out io.Writer) error {
	data, err := os.ReadFile(filepath.Join(dir, "p.js"))
	if err != nil {
		return err
	}
	s := string(data)
	start := strings.Index(s, "var A=function")
	endMark := "P.Q=g(K,I.o[1].o,y)}"
	end := strings.Index(s, endMark)
	if start < 0 || end < start {
		return fmt.Errorf("original bootstrap block not found")
	}
	block := s[start : end+len(endMark)]
	_, err = fmt.Fprintf(out, `(function(){
var window={Promise:Promise};
%s
var report={original_words:f};
report.p=p;report.m=m;report.splice_words=K.length;report.record_tag=K[0];report.record_len=K[1];
report.table_units=P.Q.length;report.program_words=t.length;report.trailer=t[t.length-1];
report.L_length=L.length;
report.terms={};
["navigator","fetch","sha256","createHash","tp-v2-input","workTime","answers","duration","cryptoChallengeEnabled","vxn","/tl","/mfc","x-kpsdk-v","j-1.","DataView","setUint32"].forEach(function(w){report.terms[w]=P.Q.indexOf(w)});
report.constants={};
[[9591,"2^52"],[12012,"H0"],[12022,"H1"],[12032,"H2"],[13620,"K0"]].forEach(function(c){var v=[c[0]];report.constants[c[1]]={pc:c[0],value:g(t,v,y,P)}});
report.passed=f===76487&&t[t.length-1]===77132&&p===76491&&m===1927&&K.length===6277&&P.Q.length===6275&&t.length===70210&&
 report.constants["2^52"].value===4503599627370496&&report.constants.H0.value===0x6a09e667&&report.constants.H1.value===0xbb67ae85&&
 report.constants.H2.value===0x3c6ef372&&report.constants.K0.value===0x428a2f98&&report.terms["/tl"]===-1;
report.reference="original p.js A(), bootstrap splice and g(); window stubbed with {Promise}";
console.log(JSON.stringify(report));
if(typeof send==="function")send(report);
return report;
})();
`, block)
	return err
}
