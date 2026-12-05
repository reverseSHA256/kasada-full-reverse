package vm

import "testing"

// Body served 2026-11-18 (config/perf-specs/fail1118): the established cipher
// helper with every local renamed. It must bind by shape, names from the body.
const liveCipherRotated1118 = "return (function(){function t(s,l){var u=l*8;return[o(s,u),o(s,u+4)];}function e(s,l,_ref6){var u=_ref6[0],m=_ref6[1];var d=l*8;s[d]=u>>24&255;s[d+1]=u>>16&255;s[d+2]=u>>8&255;s[d+3]=u&255;s[d+4]=m>>24&255;s[d+5]=m>>16&255;s[d+6]=m>>8&255;s[d+7]=m&255;}function n(s,l){var u=l[0],m=l[1];var d=0;var f=2654435769;for(var p=0;p<32;p+=1){u=u+((m<<4^m>>5)+m^d+s[d&3])|0;d=d+f|0;m=m+((u<<4^u>>5)+u^d+s[d>>11&3])|0;}return[u,m];}function r(s,_ref7,_ref8,f,p){var l=_ref7[0],u=_ref7[1];var m=_ref8[0],d=_ref8[1];var D=n(s,[m^l,d^u]);e(f,p,D);return D;}function o(s,l){return s[l]<<24|s[l+1]<<16|s[l+2]<<8|s[l+3]<<0;}function i(s){if(s.length!==8){throw new Error(\"iv must be 64-bit\");}return[o(s,0),o(s,4)];}function a(s){if(s.length!==16){throw new Error(\"key must be 128-bit\");}return[o(s,0),o(s,4),o(s,8),o(s,12)];}function c(s,l,u){var m=a(s);var d=i(l);var f=5;var p=[];var D=Math.ceil(u.length/8);var v=0;var b=0;var P=[];var y=r(m,[0,0],d,P,b++);p.push([0,u.length]);while(p.length<f&&v<D){p.push(t(u,v++));}var h=0;while(p.length>0){h=(h+y[0])%p.length;if(h<0){h+=p.length;}var E=p[h];y=r(m,y,E,P,b++);if(v<D){p[h]=t(u,v++);}else{p.splice(h,1);}}return P;}return[c,r,t];})"

func TestLiveCipherProfileAcceptsRenamedBody(t *testing.T) {
	p, ok := liveCipherProfile(liveCipherRotated1118)
	if !ok {
		t.Fatal("renamed cipher body refused")
	}
	if p.names != [8]string{"t", "e", "n", "r", "o", "i", "a", "c"} || p.exportNames != [3]string{"c", "r", "t"} {
		t.Fatalf("names %v exports %v", p.names, p.exportNames)
	}
	// One changed operator is not a renaming.
	if _, ok := liveCipherProfile(liveCipherRotated1118[:200] + "-" + liveCipherRotated1118[201:]); ok {
		t.Fatal("altered body accepted")
	}
}
