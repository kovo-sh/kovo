/**
 * Track d transitive external-call reachability for `/kovo-shared/entrypoint-sink-index.jsonl` (advisory, `$0`). A
 * lightweight call graph recorded DURING the index's own single walk (TS / JS parser files + the run's polyglot IR;
 * never a second parse): `def` = a named function / method / class / handler symbol per file, `bind` = a file-local
 * name (parameter, variable, import), `call` = a call / constructor site with its raw callee text, its import-canonical
 * form (`svc.run` -> `./services/svc.run`) and whether its head segment is an import binding.
 *
 * Resolution is syntax only: an import-qualified callee resolves through the imported module's file (relative JS
 * paths; dotted / backslash / package paths for the IR languages), an unqualified one to a same-file definition, else
 * to the repo's unique definition of that name. A call that resolves to no repo definition is an EXTERNAL call when
 * its structure says so — no sink wordlist, the reader (`rg` / `jq` / the LLM) judges what each external API does:
 *   - `external_import`: an import-bound callee no prefix of which names a repo file (a package / stdlib API);
 *   - `external_global`: a bare free identifier neither bound in its file nor defined anywhere in the repo.
 * Each entrypoint walks breadth-first with a visited set (cycles terminate, each function's external calls surface
 * once at its shortest depth) with NO hop cap: the walk is bounded by the caller's byte budget (the registered
 * `ENTRYPOINT_SINK_INDEX_MAX_BYTES`, `entriesClipped`) and its deadline probe (`entriesSkipped`), never silently.
 *
 * `authGuardFacts` reuses the same import resolution to fold each registration's mount chain (receiver middleware,
 * derived receivers, same-file and cross-file mounts) into the index's structural `authGuardObserved` fact.
 */
import { posix } from 'node:path'

/** A sink reached from an entrypoint through `via` (`file#symbol` per intermediate function, call order). */
export interface ReachableSink {
  /** `via.length + 1`: the handler's own calls are hop 1 (the index's `sink` rows). */
  readonly hops: number
  readonly via: readonly string[]
  readonly sinkKind: string
  readonly callee: string
  readonly file: string
  readonly line: number
}
/** A single-file sink site keyed by its enclosing symbol (the index's `sink` rows). */
export interface SinkSite {
  readonly file: string
  readonly line: number
  readonly symbol: string
  readonly sinkKind: string
  readonly callee: string
}
/** An entrypoint's handler: `symbol` as written at registration, `handler` its import-canonical form. */
export interface ReachEntry {
  readonly file: string
  readonly symbol: string
  readonly handler: string
}
/** One recorded call / constructor site (`canon` carries the `new.` prefix for constructors). */
export interface CallSite {
  readonly file: string
  readonly from: string
  readonly line: number
  readonly raw: string
  readonly canon: string
  readonly imported: boolean
}
export interface ReachBounds {
  readonly shouldStop: () => boolean
  /** Serialized byte budget of every entry's `reachableSinks` together (the doc's registered ceiling). */
  readonly maxBytes: number
}
export interface ReachResult {
  /** Aligned with the `entries` argument. */
  readonly perEntry: readonly (readonly ReachableSink[])[]
  /** Entries the deadline probe skipped (counted, never silent). */
  readonly entriesSkipped: number
  /** Entries whose walk the byte budget cut short or never started (counted, never silent). */
  readonly entriesClipped: number
}
export interface CallGraph {
  def(file: string, symbol: string): void
  bind(file: string, name: string): void
  call(site: CallSite): void
  /** Every recorded call site that resolves to no repo definition and is structurally external. */
  externalCalls(): SinkSite[]
  /** Repo files an import-canonical name (`./routes/api.router`) names from `from`: its module prefixes' files. */
  moduleFilesOf(from: string, canon: string): readonly string[]
  /** A registration's handler definition (`file`, `symbol`): the reach walk's start node, `null` when unresolved. */
  handlerOf(e: ReachEntry): Node | null
  reach(
    entries: readonly ReachEntry[],
    sinks: readonly SinkSite[],
    bounds: ReachBounds,
  ): ReachResult
}

type Node = { readonly file: string; readonly symbol: string }
const lastSeg = (s: string): string => s.slice(s.lastIndexOf('.') + 1)
const nodeKey = (file: string, symbol: string): string => `${file}\0${symbol}`
const stem = (rel: string): string => rel.replace(/\.[^./]+$/, '')
const JS_FILE = /\.[mc]?[jt]sx?$/
export const push = <V>(m: Map<string, V[]>, k: string, v: V): void => {
  const list = m.get(k)
  if (list) list.push(v)
  else m.set(k, [v])
}
const unique = (keys: readonly string[] | undefined): string | null =>
  keys?.length === 1 ? (keys[0] ?? null) : null
/** Split points of a canonical callee (`a.b.c` -> `a`, `a.b`), skipping a leading relative-path dot. */
const prefixes = (canon: string): string[] => {
  const out: string[] = []
  for (let i = canon.indexOf('.', 1); i !== -1; i = canon.indexOf('.', i + 1))
    out.push(canon.slice(0, i))
  return out
}

/** Per-build graph (local to one `buildEntrypointSinkIndex` call; dropped with it). */
export function createCallGraph(): CallGraph {
  const defs = new Map<string, Node>()
  const byName = new Map<string, string[]>()
  const byFile = new Map<string, string[]>()
  const bound = new Map<string, Set<string>>()
  const calls = new Map<string, CallSite[]>()
  const moduleFiles = new Map<string, readonly string[]>()
  const targetsOf = new Map<string, readonly string[]>()
  const files = new Set<string>()

  /** Repo files an import specifier names, seen from `from` (relative JS paths; IR package / namespace paths). */
  const filesFor = (from: string, mod: string): readonly string[] => {
    const cacheKey = `${posix.dirname(from)}\0${mod}`
    const hit = moduleFiles.get(cacheKey)
    if (hit) return hit
    let match: (f: string) => boolean
    if (mod.startsWith('./') || mod.startsWith('../')) {
      const p = posix.join(posix.dirname(from), mod)
      const q = p.replace(JS_FILE, '')
      match = f => [p, q, `${p}/index`, `${q}/index`].includes(stem(f)) || f === p
    } else if (JS_FILE.test(from)) match = () => false // a package import never names a repo file
    else {
      const mp = mod.replace(/^\.+/, '').replaceAll('\\', '/').replaceAll('.', '/').toLowerCase()
      const ends = (s: string): boolean => s === mp || s.endsWith(`/${mp}`)
      match = f => ends(stem(f).toLowerCase()) || ends(posix.dirname(f).toLowerCase())
    }
    const out = [...files].filter(match)
    moduleFiles.set(cacheKey, out)
    return out
  }

  /** An import-canonical callee (`<module>.<member...>`): the unique same-name definition in the module's files. */
  const viaImport = (from: string, canon: string): string | null => {
    for (const mod of prefixes(canon)) {
      const member = lastSeg(canon.slice(mod.length + 1))
      const keys = filesFor(from, mod).flatMap(f => byFile.get(f) ?? [])
      const hit = unique(keys.filter(k => lastSeg(defs.get(k)?.symbol ?? '') === member))
      if (hit !== null) return hit
    }
    return null
  }
  const resolve = (from: string, raw: string, canon: string, imported: boolean): string | null => {
    if (imported) return viaImport(from, canon)
    if (defs.has(nodeKey(from, raw))) return nodeKey(from, raw)
    const member = lastSeg(raw)
    const local = (byFile.get(from) ?? []).filter(
      k => lastSeg(defs.get(k)?.symbol ?? '') === member,
    )
    return unique(local) ?? unique(byName.get(member))
  }
  const resolveSite = (c: CallSite): string | null =>
    c.canon.startsWith('new.')
      ? resolve(c.file, c.raw, c.canon.slice(4), c.imported)
      : resolve(c.file, c.raw, c.canon, c.imported)
  /** Structural external-call class of an unresolved site; `null` = a repo object / local value member call. */
  const externalKind = (c: CallSite): string | null => {
    const canon = c.canon.startsWith('new.') ? c.canon.slice(4) : c.canon
    if (c.imported)
      return prefixes(canon).every(m => filesFor(c.file, m).length === 0) ? 'external_import' : null
    const free = !c.raw.includes('.') && !bound.get(c.file)?.has(c.raw)
    return free && !byName.has(c.raw) ? 'external_global' : null
  }
  const targets = (node: string): readonly string[] => {
    const hit = targetsOf.get(node)
    if (hit) return hit
    const out = new Set<string>()
    for (const c of calls.get(node) ?? []) {
      const t = resolveSite(c)
      if (t !== null && t !== node) out.add(t)
    }
    const list = [...out].sort()
    targetsOf.set(node, list)
    return list
  }
  const label = (k: string): string => k.replace('\0', '#')
  const startOf = (e: ReachEntry): string | null => {
    const own = nodeKey(e.file, e.symbol)
    if (defs.has(own) || calls.has(own)) return own
    return resolve(e.file, e.symbol, e.handler, e.handler !== e.symbol)
  }

  return {
    def(file, symbol) {
      files.add(file)
      const k = nodeKey(file, symbol)
      if (defs.has(k)) return
      defs.set(k, { file, symbol })
      push(byName, lastSeg(symbol), k)
      push(byFile, file, k)
    },
    bind(file, name) {
      const set = bound.get(file)
      if (set) set.add(name)
      else bound.set(file, new Set([name]))
    },
    call(site) {
      files.add(site.file)
      push(calls, nodeKey(site.file, site.from), site)
    },
    externalCalls() {
      const out: SinkSite[] = []
      for (const list of calls.values())
        for (const c of list) {
          const sinkKind = resolveSite(c) === null ? externalKind(c) : null
          if (sinkKind !== null)
            out.push({ file: c.file, line: c.line, symbol: c.from, sinkKind, callee: c.canon })
        }
      return out
    },
    moduleFilesOf(from, canon) {
      return [...new Set([canon, ...prefixes(canon)].flatMap(m => filesFor(from, m)))].sort()
    },
    handlerOf(e) {
      const start = startOf(e)
      return start === null ? null : (defs.get(start) ?? null)
    },
    reach(entries, sinks, { shouldStop, maxBytes }) {
      const sinksBy = new Map<string, SinkSite[]>()
      for (const s of sinks) push(sinksBy, nodeKey(s.file, s.symbol), s)
      let entriesSkipped = 0
      let entriesClipped = 0
      let bytes = 0
      const perEntry = entries.map((e): ReachableSink[] => {
        const halted = shouldStop() ? 'skipped' : bytes > maxBytes ? 'clipped' : null
        if (halted === 'skipped') entriesSkipped += 1
        if (halted === 'clipped') entriesClipped += 1
        if (halted !== null) return []
        const own = nodeKey(e.file, e.symbol)
        const start = sinksBy.has(own) ? own : startOf(e)
        if (start === null) return []
        const seen = new Set([start])
        const out: ReachableSink[] = []
        let frontier: { node: string; via: string[] }[] = [{ node: start, via: [] }]
        for (let hops = 2; frontier.length > 0; hops += 1) {
          if (shouldStop()) {
            entriesSkipped += 1
            return out
          }
          const next: typeof frontier = []
          for (const { node, via } of frontier)
            for (const t of targets(node)) {
              if (seen.has(t)) continue
              seen.add(t)
              const path = [...via, label(t)]
              next.push({ node: t, via: path })
              for (const { sinkKind, callee, file, line } of sinksBy.get(t) ?? []) {
                const row = { hops, via: path, sinkKind, callee, file, line }
                bytes += Buffer.byteLength(JSON.stringify(row)) + 1
                if (bytes > maxBytes) {
                  entriesClipped += 1
                  return out
                }
                out.push(row)
              }
            }
          frontier = next
        }
        return out
      })
      return { perEntry, entriesSkipped, entriesClipped }
    },
  }
}

// ---- structural pre-login facts (mount-chain layers) -------------------------------------------------------------
/**
 * `guarded`: the policy model attributes a guard to the handler, or a mount-chain layer names a policy-guard symbol;
 * `unguarded_in_scope`: the policy model was built and the route's whole observed mount chain is empty (no chain
 * entry, enclosing decorator / base, wrapping call, decorated / defaulted parameter, receiver middleware, path-prefix
 * registration or layered mount); `unknown`: unclassified layers, or a degraded policy model. Config-global guards
 * (framework settings files) are outside the syntactic scope: `in_scope` names exactly that bound.
 */
export type AuthGuardObserved = 'guarded' | 'unguarded_in_scope' | 'unknown'
/** A route registration: its receiver (`router` / `app`), method, path, chain and enclosing-scope layers. */
export interface MountEntry {
  readonly file: string
  readonly line: number
  readonly symbol: string
  readonly handler: string
  readonly chain: readonly string[]
  readonly receiver: string | null
  readonly method: string
  readonly path: string | null
  readonly scope: readonly string[]
  /** The handler is named through an import (a candidate mount of another file's routes). */
  readonly imported: boolean
}
/** Receiver middleware (`r.m(mw...)`, `ordered`: applies to later registrations) or an unordered decorator hook. */
export interface MountLayer {
  readonly line: number
  readonly ordered: boolean
  readonly names: readonly string[]
  /** Import-canonical names (cross-file mounts) and same-file plain names (local receiver mounts). */
  readonly mounts: readonly string[]
  readonly locals: readonly string[]
}
/** `child = parent.m(args...)`: a derived receiver (route groups) inherits its parent's layers plus `names`. */
export interface MountDerive {
  readonly line: number
  readonly parent: string
  readonly names: readonly string[]
}
interface MountGraph<E extends MountEntry> {
  readonly entries: readonly E[]
  /** Both keyed `file\0receiver`. */
  readonly layers: ReadonlyMap<string, readonly MountLayer[]>
  readonly derives: ReadonlyMap<string, readonly MountDerive[]>
  readonly graph: Pick<CallGraph, 'moduleFilesOf'>
  /** The policy model's guard symbols (last segments); `null` = the policy model degraded. */
  readonly guardSymbols: ReadonlySet<string> | null
  /** The policy model attributes a guard to this registration's handler. */
  readonly guardedHandler: (e: E) => boolean
}
/** `a` covers `b` as a strictly shorter path prefix on a segment boundary (or a trailing `*` wildcard). */
const coversPath = (a: string | null, b: string | null): boolean => {
  if (a === null || b === null || a === b) return false
  if (a.endsWith('*')) return b.startsWith(a.slice(0, -1))
  return a === '/' || b.startsWith(a.endsWith('/') ? a : `${a}/`)
}
const baseOf = (rel: string): string => {
  const segs = rel.split('/')
  const name = segs.at(-1) ?? rel
  const last = name.includes('.') ? name.slice(0, name.lastIndexOf('.')) : name
  return (last === 'index' || last === '__init__') && segs.length > 1 ? (segs.at(-2) ?? last) : last
}

/**
 * `authGuardObserved` per entry (aligned with `acc.entries`). A layer is anything a request may pass before the
 * handler; only the policy model (or a layer naming one of its guard symbols) attests a guard, never a name list.
 * Cross-file mounts resolve through the call graph's import resolution, else (over-approximating, so never toward
 * `unguarded_in_scope`) every route file sharing the mounted name's base segment.
 */
export function authGuardFacts<E extends MountEntry>(acc: MountGraph<E>): AuthGuardObserved[] {
  const key = (file: string, name: string): string => `${file}\0${name}`
  const guardSyms = acc.guardSymbols
  const asHandler = new Map<string, E[]>()
  const onReceiver = new Map<string, E[]>()
  for (const e of acc.entries) {
    if (!e.imported) push(asHandler, key(e.file, e.symbol), e)
    if (e.receiver !== null) push(onReceiver, key(e.file, e.receiver), e)
  }
  type Rec = { file: string; receiver: string; layer: MountLayer }
  const recs: Rec[] = [...acc.layers].flatMap(([k, ls]) => {
    const [file = '', receiver = ''] = k.split('\0')
    return ls.map(layer => ({ file, receiver, layer }))
  })
  const asLocal = new Map<string, Rec[]>()
  for (const r of recs) for (const n of r.layer.locals) push(asLocal, key(r.file, n), r)
  /** Layers on `recv` before `line`: its middleware, its derivation parents and every same-file mount of it. */
  const recvLayers = (
    file: string,
    recv: string | null,
    line: number,
    seen: Set<string>,
  ): string[] => {
    const k = recv === null ? null : key(file, recv)
    if (k === null || seen.has(`${k}\0${line}`)) return []
    seen.add(`${k}\0${line}`)
    const up = (r: string | null, at: number): string[] => recvLayers(file, r, at, seen)
    return [
      ...(acc.layers.get(k) ?? []).flatMap(l => (!l.ordered || l.line < line ? l.names : [])),
      ...(acc.derives.get(k) ?? []).flatMap(d => [...d.names, ...up(d.parent, d.line)]),
      ...(asHandler.get(k) ?? []).flatMap(e => [...e.chain, ...e.scope, ...up(e.receiver, e.line)]),
      ...(asLocal.get(k) ?? []).flatMap(r => [
        ...r.layer.names.filter(n => n !== recv),
        ...up(r.receiver, r.layer.line),
      ]),
    ]
  }
  const local = (e: E): string[] => [
    ...e.chain,
    ...e.scope,
    ...recvLayers(e.file, e.receiver, e.line, new Set()),
  ]
  const routeFiles = [...new Set(acc.entries.map(e => e.file))]
  const targets = (from: string, canon: string): string[] => {
    const hit = acc.graph.moduleFilesOf(from, canon)
    const flat = canon.replaceAll('\\', '/').replaceAll(':', '/').replaceAll('.', '/')
    const segs = flat.split('/').filter(Boolean).slice(-2)
    const files = hit.length > 0 ? hit : routeFiles.filter(f => segs.includes(baseOf(f)))
    return files.filter(f => f !== from)
  }
  const edges = [
    ...acc.entries
      .filter(e => e.imported)
      .map(e => ({ from: e.file, to: e.handler, layers: local(e) })),
    ...recs.flatMap(({ file, receiver, layer: l }) =>
      l.mounts.map(to => {
        const others = l.names.filter(n => n !== to)
        return {
          from: file,
          to,
          layers: [...others, ...recvLayers(file, receiver, l.line, new Set())],
        }
      }),
    ),
  ].map(m => ({ ...m, targets: targets(m.from, m.to) }))
  const inherited = new Map<string, Set<string>>()
  for (let grew = true; grew;) {
    grew = false
    for (const m of edges) {
      const layers = [...m.layers, ...(inherited.get(m.from) ?? [])]
      for (const t of m.targets) {
        const set = inherited.get(t) ?? new Set<string>()
        const before = set.size
        for (const l of layers) set.add(l)
        inherited.set(t, set)
        grew ||= set.size > before
      }
    }
  }
  return acc.entries.map((e): AuthGuardObserved => {
    if (guardSyms === null) return 'unknown'
    const layers = [...local(e), ...(inherited.get(e.file) ?? [])]
    const guarded = acc.guardedHandler(e) || layers.some(l => guardSyms.has(lastSeg(l)))
    if (guarded) return 'guarded'
    // An earlier same-receiver registration under a covering path with another method may be middleware.
    const prefixed = (onReceiver.get(key(e.file, e.receiver ?? '')) ?? []).some(
      o => o.line < e.line && o.method !== e.method && coversPath(o.path, e.path),
    )
    return layers.length === 0 && !prefixed ? 'unguarded_in_scope' : 'unknown'
  })
}
