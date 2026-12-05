package vm

import "testing"

// A handler fusion first met live on 2026-11-15: scope-chain write, then
// `a(n, l !== u)` with BOTH operands read as values, then the conditional
// jump. It must have a plan, and that plan must be the value-value one, not
// the register-value sibling.
func TestWriteCompareBranchValuesHasAPlan(t *testing.T) {
	const source = "function(n,e,a,v,i,o){for(var i=e(n),o=e(n),r=v(n);r;r=r.O)if(i in r.v){r.v[i]=o;var l=e(n),u=e(n);a(n,l!==u),e(n)?e(n):n.R[0]=e(n);return}throw 'ball'}"
	plan, ok := CompileLiveCalls(source)
	if !ok {
		t.Fatal("no plan for the value-value write-compare-branch handler")
	}
	if plan.operation != "write-compare-branch-values" {
		t.Fatalf("operation = %q", plan.operation)
	}
}
