// The referee: Microsoft's own compiler reads the original files and says which declaration each call leads to.
const ts=require('typescript'),fs=require('fs');const [entry,out]=process.argv.slice(2);
const p=ts.createProgram([entry],{allowJs:true,checkJs:false,target:99,module:99,moduleResolution:100,noEmit:true,maxNodeModuleJsDepth:20,skipLibCheck:true,lib:["lib.esnext.d.ts","lib.dom.d.ts"]});const c=p.getTypeChecker();
const fns=[],ix=new Map(),calls=[];const pos=(s,x)=>{const q=s.getLineAndCharacterOfPosition(x);return[q.line,q.character]};
const files=p.getSourceFiles().filter(f=>!f.isDeclarationFile);
for(const s of files)(function w(n){if(ts.isFunctionLike(n)&&n.body){ix.set(n,fns.length);fns.push([s.fileName,n.pos,n.end])}ts.forEachChild(n,w)})(s);
for(const s of files)(function w(n){if((ts.isCallExpression(n)||ts.isNewExpression(n))){let e=n.expression;while(ts.isParenthesizedExpression(e))e=e.expression;let t=null;try{const g=c.getResolvedSignature(n);let d=g&&g.declaration;
 if(d&&!d.body&&d.parent&&d.symbol&&d.symbol.declarations)d=d.symbol.declarations.find(x=>x.body)||d;if(d&&ix.has(d))t=ix.get(d);else if(d)t=-1}catch(x){}
 calls.push([s.fileName,e.getStart(),t,n.pos,e.end])}ts.forEachChild(n,w)})(s);
fs.writeFileSync(out,JSON.stringify({files:files.map(f=>[f.fileName,f.text]),fns,calls}));console.log(files.length,'files',fns.length,'fns',calls.length,'calls',calls.filter(x=>x[2]>=0).length,'with a known target');
