package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Babel runs only as a reference-analysis step. Original source ranges and
// byte hashes are exported; no rewritten code is trusted by the Go VM.
const astReference = `
const fs=require('fs'),crypto=require('crypto'),root=process.argv[1];
const parser=require(root+'/node_modules/@babel/parser');
const traverse=require(root+'/node_modules/@babel/traverse').default;
const generate=require(root+'/node_modules/@babel/generator').default;
const files=process.argv.slice(2),reports=[];
const hash=s=>crypto.createHash('sha256').update(s).digest('hex');
for(const file of files){
 const src=fs.readFileSync(file,'utf8'),ast=parser.parse(src),functions=[],dispatch=[],variables=[],exported_handlers=[];
 traverse(ast,{
  AssignmentExpression(p){const l=p.node.left,r=p.node.right;if(l.type!=='MemberExpression'||l.computed||l.object.type!=='Identifier'||l.object.name!=='exports'||r.type!=='FunctionExpression')return;
   const reads=[],writes=[],calls=[];p.get('right').traverse({MemberExpression(q){const text=src.slice(q.node.start,q.node.end);if(q.parentPath.isAssignmentExpression()&&q.key==='left')writes.push({source:text,start:q.node.start,end:q.node.end});else reads.push({source:text,start:q.node.start,end:q.node.end})},CallExpression(q){calls.push({callee:src.slice(q.node.callee.start,q.node.callee.end),start:q.node.start,end:q.node.end})}});
   exported_handlers.push({name:l.property.name,start:r.start,end:r.end,sha256:hash(src.slice(r.start,r.end)),reads,writes,calls})},
  FunctionDeclaration(p){functions.push({name:p.node.id.name,start:p.node.start,end:p.node.end,sha256:hash(src.slice(p.node.start,p.node.end))})},
  VariableDeclarator(p){if(p.node.id.type==='Identifier'&&p.node.init&&p.node.init.type!=='StringLiteral'){
   let init=src.slice(p.node.init.start,p.node.init.end);if(init.length<300)variables.push({name:p.node.id.name,init,start:p.node.start,end:p.node.end})}},
  NewExpression(p){if(p.node.callee.type!=='Identifier'||p.node.callee.name!=='Proxy')return;
   const arr=p.node.arguments[0];if(!arr||arr.type!=='ArrayExpression'||arr.elements.length<80||!arr.elements.every(n=>n&&n.type==='FunctionExpression'))return;
   dispatch.push({start:arr.start,end:arr.end,handlers:arr.elements.map((fn,op)=>{
    const text=src.slice(fn.start,fn.end),copy=parser.parse('('+text+')');let i=0;
    traverse(copy,{Scope(q){for(const binding of Object.values(q.scope.bindings)){if(binding.identifier.name.startsWith('__arg'))continue;q.scope.rename(binding.identifier.name,'__arg'+i++)}}});
    const canonical=generate(copy,{compact:true,comments:false}).code;
    return {op,start:fn.start,end:fn.end,sha256:hash(text),canonical_sha256:hash(canonical),source:text,canonical};
   })});
  }
 });
 reports.push({file,sha256:hash(src),parser_version:require(root+'/node_modules/@babel/parser/package.json').version,traverse_version:require(root+'/node_modules/@babel/traverse/package.json').version,functions,variables,dispatch,exported_handlers});
}
const matches=[];
if(reports.length===2&&reports.every(r=>r.dispatch.length===1)){
 for(const h of reports[1].dispatch[0].handlers){const candidates=reports[0].dispatch[0].handlers.filter(x=>x.canonical_sha256===h.canonical_sha256).map(x=>x.op);matches.push({new_op:h.op,candidates})}
}
console.log(JSON.stringify({reports,matches,limitation:'Alpha-normalized AST equality is a structural candidate only; helper bindings and operand/bootstrap semantics require separate original-code observations.'}));
`

func astRun(inputs []string, out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{"-e", astReference, filepath.Join(home, ".local/re-tools")}
	args = append(args, inputs...)
	cmd := exec.CommandContext(ctx, "node", args...)
	b, err := cmd.Output()
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			return fmt.Errorf("Babel: %w: %s", err, e.Stderr)
		}
		return err
	}
	return os.WriteFile(filepath.Join(out, "babel-inventory.json"), b, 0600)
}
