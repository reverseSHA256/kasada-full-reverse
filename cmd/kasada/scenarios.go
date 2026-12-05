package main

// All values in these reference experiments are synthetic and unrelated to
// HAR cookies, tokens or header values. Calls enter the original VM closures.
const primitiveScenario = `
if(window.__vmResearchInvoke){
 __vmResearch.observations=[];
 __vmResearch.captureSyntheticValues=true;
 function observe(name,entry,args,receiver){try{var value=__vmResearchInvoke(entry,args,receiver);__vmResearch.observations.push({name:name,entry:entry,args:args,result:value})}catch(e){__vmResearch.observations.push({name:name,entry:entry,args:args,error:String(e)})}}
 ["","a","abc","hello", "é", "😀"].forEach(function(s){observe("xor-default",5418,[s]);observe("xor-key",5418,[s,"xy"])});
 [{x:1},{a:"abc",nested:[true,null]},[1,2,3],{text:"é"},{text:"😀"}].forEach(function(obj){observe("serialize-xor-base64",24560,[obj],{lrp:window})});
 ["0000000000000","0000000000001","000000000001f","1000000000000","fffffffffffff"].forEach(function(s){observe("difficulty-score",9523,[s])});
 var hashes=__vmResearchReadSlot(5014,386);
 ["","abc","é","😀"].forEach(function(s){["sha224","sha256"].forEach(function(kind){try{__vmResearch.observations.push({name:kind,args:[s],result:hashes[kind](s)})}catch(e){__vmResearch.observations.push({name:kind,args:[s],error:String(e)})}})});
 ["sha224","sha256"].forEach(function(kind){
  var fn=hashes[kind];__vmResearch.observations.push({name:"hash-api",kind:kind,keys:Object.keys(fn),hmac_type:typeof fn.hmac});
  [["",""],["key","The quick brown fox jumps over the lazy dog"],["é","😀"],["😀","é"],["a".repeat(100),"long key"],["\ud800","x"],["x","\ud800"],["x","\udc00"],["x","\ud800A"]].forEach(function(pair){var units=pair.map(function(s){var a=[];for(var j=0;j<s.length;j++)a.push(s.charCodeAt(j));return a});try{var h=fn.hmac;__vmResearch.observations.push({name:kind+"-hmac",args:pair,units:units,result:h(pair[0],pair[1])})}catch(e){__vmResearch.observations.push({name:kind+"-hmac",args:pair,units:units,error:String(e)})}});
  [[240,144,128,128],[239,191,189],[240,144,129,129]].forEach(function(bytes){__vmResearch.observations.push({name:kind+"-hmac-bytes",args:["x",bytes],result:fn.hmac("x",bytes)})});
 });
 [
  {vxn:{qdw:0,xqn:2,zsr:""},exn:"tp-v2-input",ykj:""},
  {vxn:{qdw:10,xqn:2,zsr:""},exn:"tp-v2-input",ykj:""},
  {vxn:{qdw:10,xqn:2,zsr:"suffix"},exn:"test",ykj:"optional"}
 ].forEach(function(cfg){observe("pow-chain",9729,[cfg,137,"0123456789abcdef0123456789abcdef"])});
}
`

const configureScenario = `
__vmResearch.configuration={endpoints:[{domain:"127.0.0.1",path:"/protected",method:"POST"}],resourceAddress:location.origin+"/00000000-0000-0000-0000-000000000000/00000000-0000-0000-0000-000000000000/"};
try{var result=KPSDK.configure(__vmResearch.configuration);Promise.resolve(result).then(function(value){__vmResearch.configure_result=value},function(error){__vmResearch.configure_error=String(error)})}catch(error){__vmResearch.configure_error=String(error)};
`
