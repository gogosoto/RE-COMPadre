"""Scores RE-COMPadre on squashed open-source code. Its source map is hidden from the tool and used only here, to find the original place of each call.
The referee is TypeScript's compiler, which reads the originals (referee.js). See README.md in the folder above."""
import json,sys,os,re,bisect,collections,time
from recompadre import js,jsfiles
def score(bundle,truth,show=0):
    F=jsfiles.Files(bundle); F.list=[x for x in F.list if not x[0].endswith('.map')]
    b=open(bundle,'rb').read(); t0=time.time(); r=js.Reader(F); uses=r.finish(); dt=time.time()-t0
    m=js.Map.__new__(js.Map); real=js.Map.tidy; js.Map.tidy=staticmethod(lambda s:s); m=js.Map(open(bundle+'.map','rb').read()); js.Map.tidy=staticmethod(real)
    T=json.load(open(truth)); text={}; lines={}
    for f,t in T['files']:
        k='/'.join(f.split('/')[-4:]); text[f]=t; lines[f]=[0]+[x.end() for x in re.finditer('\n',t)]
    d=os.path.dirname(os.path.abspath(bundle))
    def norm(s):
        s=s.split('?')[0].replace('webpack://','').replace('file://','')
        if s in text: return s
        p=os.path.normpath(os.path.join(d,s))
        if p in text: return p
        c=[f for f in text if f.endswith('/'+s.lstrip('./'))]
        return c[0] if len(c)==1 else None
    src=[norm(s) for s in m.sources]
    def orig(h):
        if not h: return None
        f=src[h[0]]
        if not f or h[1]>=len(lines[f]): return None
        return f,lines[f][h[1]]+h[2]
    byfile=collections.defaultdict(list)
    for i,(f,a,z) in enumerate(T['fns']): byfile[f].append((a,z,i))
    def fnat(p):
        best=None
        for a,z,i in byfile[p[0]]:
            if a<=p[1]<z and (best is None or z-a<best[0]): best=(z-a,i)
        return best and best[1]
    start=collections.defaultdict(list)
    for f,s,t,a,z in T['calls']: start[f,s].append((t,z))
    fnmap={}
    for i,f in enumerate(r.fns):
        if f.mod.fn==i: continue
        body=f.node.child_by_field_name('body'); c={fnat(p) for p in (orig(m.first(r.unit(0,x),r.unit(0,f.z))) for x in (body.start_byte+1,f.a+1)) if p}
        if c: fnmap[i]=c
    right=wrong=unk=0; bad=[]; known=missed=0; ms=collections.Counter()
    for n,callee,args,scope,fi,mod,new in r.calls:
        x=callee
        while x.type in('parenthesized_expression','sequence_expression'): x=x.named_children[-1]
        p=orig(m.at(*r.unit(0,x.start_byte),exact=True))
        if not p or p not in start or len(start[p])!=1: continue
        t=start[p][0][0]
        if t is None or t<0: continue
        known+=1
        v=r.target(r.ev(x,scope),x,new)
        if not isinstance(v,int):
            missed+=1; ms[re.sub(r'::.*','::..',v)[:40] if v[0] not in '*?' else v[:18]]+=1; continue
        g=fnmap.get(v)
        if g and t in g: right+=1
        elif g is None: unk+=1
        else:
            wrong+=1; bad.append((T['fns'][t],[T['fns'][q] for q in g if q is not None],b[x.start_byte-30:x.end_byte+10],p,r.full[v]))
    # modules
    seen={h[0] for row in m.rows.values() for h in row[1]}; want={i for i in seen if m.content[i] and not m.sources[i].startswith('webpack/')}
    got=collections.Counter(); inv=[]; mixed=0
    for q in r.mods:
        if q.how=='file': continue
        c=collections.Counter(h[0] for h in (m.first(r.unit(0,a),r.unit(0,q.z)) for a in range(q.a+1,q.z,max(1,(q.z-q.a)//40))) if h)
        t=b[q.a:q.z]
        if c: got[c.most_common(1)[0][0]]+=1; mixed+=c.most_common(1)[0][1]<0.9*sum(c.values())
        elif not re.search(rb'exports=(require\(|JSON\.parse|[\[{])',t): inv.append(t[:80])
    miss=[m.sources[i] for i in want-set(got)]
    print(f"{os.path.basename(bundle):26} {len(b)/1e6:5.2f} MB {dt:5.1f}s | {len(r.fns):5} functions, {len([q for q in r.mods if q.how!='file']):3} modules found {len(set(got)&want):3} of {len(want):3} files, {sum(c>1 for c in got.values())} doubled, {mixed} mixed, {len(inv)} unexplained | calls the referee knows {known:5}: resolved {right+wrong:5} right {right:5} wrong {wrong} ({100*right/max(1,right+wrong):.2f}%) no original {unk} left open {missed}")
    for x in bad[:show]: print('   WRONG',x)
    if show: print('   modules missing:',miss[:6],inv[:3],[m.sources[k] for k,c in got.items() if c>1])
    if show: print('   open:',ms.most_common(14))
    return r,m
if __name__=='__main__':
    for bundle, truth in zip(sys.argv[1::2], sys.argv[2::2]):
        score(bundle, truth, 5)
