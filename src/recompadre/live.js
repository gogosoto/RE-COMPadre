// Runs inside the watched program. C is replaced by the settings live.py sends. Counting happens in C, because a script call costs microseconds.
const C = "@CONFIG@";
const MAX = 4096, SEEN = 8192, RSIZE = 192;
const recs = Memory.alloc(MAX * RSIZE), used = Memory.alloc(4), from = Memory.alloc(SEEN * 24), quota = Memory.alloc(4);
quota.writeU32(C.samples);
const cm = new CModule(`
#include <gum/guminterceptor.h>
#include <gum/gummemory.h>
#include <string.h>
#define MAX 4096
#define SEEN 8192
typedef struct { volatile gint n; volatile gint k; gint id; gint pad; } F;
typedef struct { gint seq, id, done, tid; guint64 a[4], ret, back; guint8 text[4][24]; guint64 pad[4]; } R;
typedef struct { volatile gint n; gint id; gpointer back; guint64 pad; } S;
extern R recs[MAX]; extern volatile gint used; extern S from[SEEN]; extern gint quota;
void onEnter(GumInvocationContext *ic) {
  F *f = GUM_IC_GET_FUNC_DATA(ic, F *);
  gint *slot = GUM_IC_GET_INVOCATION_DATA(ic, gint);
  guint64 back = (guint64) gum_invocation_context_get_return_address(ic);
  guint h = (guint) ((back >> 1) * 31 + f->id * 7919) % SEEN, i;
  *slot = -1;
  g_atomic_int_add(&f->n, 1);
  for (i = 0; i != 64; i++) {
    S *s = &from[(h + i) % SEEN];
    if (s->back == NULL && g_atomic_int_add(&s->n, 1) == 0) { s->id = f->id; s->back = (gpointer) back; break; }
    if (s->back == (gpointer) back && s->id == f->id) { g_atomic_int_add(&s->n, 1); break; }
  }
  if (g_atomic_int_add(&f->k, 1) < quota) {
    gint q = g_atomic_int_add(&used, 1);
    R *r = &recs[q % MAX];
    r->done = 0; r->seq = q; r->id = f->id; r->tid = gum_invocation_context_get_thread_id(ic); r->back = back;
    for (i = 0; i != 4; i++) {
      gsize got = 0; guint8 *b;
      gpointer p = gum_invocation_context_get_nth_argument(ic, i);
      r->a[i] = (guint64) p;
      memset(r->text[i], 0, 24);
      if ((guint64) p > 0xffff && (b = gum_memory_read(p, 24, &got)) != NULL) { memcpy(r->text[i], b, got > 24 ? 24 : got); g_free(b); }
    }
    *slot = q;
  }
}
void onLeave(GumInvocationContext *ic) {
  gint q = *GUM_IC_GET_INVOCATION_DATA(ic, gint);
  R *r;
  if (q < 0) return;
  r = &recs[q % MAX];
  if (r->seq != q) return;
  r->ret = (guint64) gum_invocation_context_get_return_value(ic);
  r->done = 1;
}
void onProbe(GumInvocationContext *ic) { g_atomic_int_add(GUM_IC_GET_FUNC_DATA(ic, volatile gint *), 1); }
`, { recs, used, from, quota });

let mod = null, hooks = [], fdata = Memory.alloc(16 * Math.max(1, C.funcs.length)), pdata = Memory.alloc(4 * Math.max(1, C.probes.length)), last = 0, waiting = [], skipped = [], armed = new Map(), threads = null, hits = {}, hitCount = 0, watch = null, off = false;
const live = {}, following = {}, later = [];

const place = p => {
  const a = ptr(p);
  if (mod !== null && a.compare(mod.base) >= 0 && a.compare(mod.base.add(mod.size)) < 0) return a.sub(mod.base).toString();
  try { const d = DebugSymbol.fromAddress(a); if (d.moduleName) return d.moduleName + '!' + (d.name || a.sub(Process.getModuleByName(d.moduleName).base)); } catch (e) { }
  return '?' + a;
};

function follow(i, sites, target) {                                   // where do the calls made here really go? The first runs are enough
  let left = 100;
  const h = Interceptor.attach(target, {
    onEnter() {
      if (left-- <= 0 || following[this.threadId]) return;
      this.on = following[this.threadId] = true;
      Stalker.follow(this.threadId, { events: { call: true }, onReceive(e) {
        for (const [f, t] of Stalker.parse(e, { annotate: false })) {
          const q = f.sub(mod.base).toUInt32();
          if (sites.has(q)) { const k = q + '>' + t; live[k] = (live[k] || 0) + 1; }
        }
      } });
    },
    onLeave() { if (this.on) { Stalker.unfollow(this.threadId); delete following[this.threadId]; } }
  });
  hooks.push(h);
}

function arm(t) {
  if (off || armed.has(t.id)) return;
  try { t.setHardwareWatchpoint(0, watch, C.size, 'w'); armed.set(t.id, t); } catch (e) { hits.error = String(e); }
}

function disarm() {
  if (threads !== null) { threads.detach(); threads = null; }
  for (const t of armed.values()) try { t.unsetHardwareWatchpoint(0); } catch (e) { }
  armed.clear();
}

if (C.writes !== null) Process.setExceptionHandler(e => {
  if (watch === null || !['breakpoint', 'single-step'].includes(e.type)) return false;
  if (off) return true;
  const k = e.context.pc.toString();
  let v = '?';
  try { v = watch.readByteArray(C.size); v = Array.from(new Uint8Array(v)).reverse().map(x => x.toString(16).padStart(2, '0')).join(''); } catch (x) { }
  hits[k] = [(hits[k] || [0])[0] + 1, v, Process.getCurrentThreadId()];
  if (++hitCount >= 20000) { off = true; setTimeout(disarm, 0); }       // a value that changes all the time would slow the program down
  return true;
});

function probe(a, b) {                                                 // in batches: a big program has more functions than one request can hook
  if (mod === null) { later.push([a, b]); return; }                    // a library that is not loaded yet: install() does it
  for (let i = a; i < b; i++) try { hooks.push(Interceptor.attach(mod.base.add(C.probes[i]), cm.onProbe, pdata.add(4 * i))); } catch (e) { skipped.push([C.probes[i], '']); }
  Interceptor.flush();
}

function install() {
  if (C.joined) memory();                                              // before our own hooks change anything
  if (C.funcs.some(f => f.sites.length)) for (const x of Process.enumerateModules()) if (mod === null || x.path !== mod.path) Stalker.exclude(x);
  C.funcs.forEach((f, i) => {
    let t = null;
    try {
      if (f.rva !== null) { if (mod === null) return; t = mod.base.add(f.rva); }
      else t = f.lib ? Process.getModuleByName(f.lib).getExportByName(f.name) : Module.getGlobalExportByName(f.name);
      fdata.add(16 * i + 8).writeS32(i);
      hooks.push(Interceptor.attach(t, { onEnter: cm.onEnter, onLeave: cm.onLeave }, fdata.add(16 * i)));
      if (f.sites.length) follow(i, new Set(f.sites), t);
    } catch (e) { skipped.push([f.name, String(e.message || e)]); }
  });
  Interceptor.flush();
  if (mod !== null) later.splice(0).forEach(r => probe(...r));
  if (C.writes !== null) {
    watch = C.writes.rva !== null ? (mod === null ? null : mod.base.add(C.writes.rva)) : ptr(C.writes.addr);
  }
}

function memory() {                                                    // which 64 KB pieces of code differ from the file?
  const out = [];
  if (mod !== null) for (const [rva, size, sum] of C.code) {
    try { const b = mod.base.add(rva).readByteArray(size); if (Checksum.compute('sha256', b) !== sum) { if (out.length < 32) send({ t: 'code', rva }, b); out.push(rva); } }
    catch (e) { out.push(-1); }
  }
  return out;
}

function take(fresh, ending) {
    const n = used.readU32(), r = [], calls = [], names = {};
    const todo = waiting;
    waiting = [];
    for (let q = Math.max(last, n - MAX); q < n; q++) todo.push(q);
    for (const q of todo) {
      const p = recs.add((q % MAX) * RSIZE);
      if (p.readS32() !== q) continue;
      if (!p.add(8).readS32() && !fresh && !ending) { waiting.push(q); continue; }        // it may still return before anyone asks
      const w = i => p.add(16 + 8 * i).readU64().toString();
      const text = [0, 1, 2, 3].map(i => Array.from(new Uint8Array(p.add(64 + 24 * i).readByteArray(24))));
      r.push([p.add(4).readS32(), p.add(12).readS32(), [w(0), w(1), w(2), w(3)], p.add(8).readS32() ? w(4) : null, place(p.add(56).readPointer()), text]);
    }
    const lost = Math.max(0, n - MAX - last);
    last = n;
    for (let i = 0; i < SEEN; i++) { const p = from.add(24 * i); if (!p.add(8).readPointer().isNull()) calls.push([p.add(4).readS32(), place(p.add(8).readPointer()), p.readU32()]); }
    if (fresh) C.funcs.forEach((_, i) => fdata.add(16 * i + 4).writeU32(0));
    Stalker.flush();
    const seen = Object.entries(live).map(([k, c]) => { const [a, b] = k.split('>'); return [Number(a), place(b), c]; });
    const h = Object.entries(hits).map(([k, v]) => k === 'error' ? [k, v] : [place(k), ...v]);
    const probes = C.probes.length ? Array.from(new Uint32Array(pdata.readByteArray(4 * C.probes.length))) : [];
    return { counts: C.funcs.map((_, i) => fdata.add(16 * i).readU32()), samples: r, lost, calls, seen, writes: h, full: off, probes, skipped, found: mod !== null, threads: armed.size };
}

rpc.exports = {
  take,
  probe,
  start() {                                                            // a paused program refuses this. Never list threads later on: that can freeze it
    if (watch !== null) threads = Process.attachThreadObserver({ onAdded: arm, onRemoved: t => { armed.delete(t.id); } });
  },
  memory,
  release() {                                                          // in this order: a trap that fires after we are gone would kill the program
    off = true;
    disarm();
    hooks.splice(-2000).forEach(h => h.detach());                       // in batches, called until none are left
    Interceptor.flush();
    return hooks.length;
  },
  dispose() {                                                          // Frida calls this when the program ends and when our own process disappears
    try { if (!off) send({ t: 'end', d: take(false, true) }); } catch (e) { }
    off = true;
    const traps = armed.size;
    disarm();
    if (traps) Thread.sleep(0.2);                                      // a write that is under way still ends in our handler, and not in a crash
  }
};

if (C.file === null) install();
else {
  let done = false;
  const same = m => {
    if (done || m.name.toLowerCase() !== C.file.toLowerCase()) return;
    let ok = false;
    send({ t: 'module', path: m.path });
    recv('module', x => { ok = x.ok; }).wait();                        // live.py checks the fingerprint before any code of ours touches it
    if (ok) { done = true; mod = m; install(); }
  };
  Process.enumerateModules().forEach(same);
  if (!done) { if (C.funcs.some(f => f.rva === null)) install(); else Process.attachModuleObserver({ onAdded: same }); }
}
