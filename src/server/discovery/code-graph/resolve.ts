/**
 * O(N) in-memory call resolver for the code graph. Each call site is resolved at the first tier that yields a hit:
 *   1 lexical (same file, enclosing scope) -> 2 self / self-super / self-sub (receiver is `this`/`self`) ->
 *   3 typed / typed-super / typed-sub / receiver-type (declared type of the receiver) -> 4 relative import ->
 *   5 name-unique (exactly one non-local def with that name; never for `is_local=1` defs or `expr` receivers).
 * Ambiguous calls stay unresolved (no edge) and are reported as a frontier by the query engine.
 */
import { posix } from 'node:path'
import { edgeRank, isPackageEntryStem } from './grammar-fields.ts'
import type { EdgeTier, ReceiverKind } from './types.ts'

export interface IndexedDef {
  readonly id: number
  readonly fid: number
  readonly pid: number | null
  readonly name: string
  readonly owner: string | null
  readonly isLocal: 0 | 1
  readonly startLine: number
  readonly endLine: number
}

export interface IndexedCall {
  readonly id: number
  readonly fid: number
  readonly cid: number | null
  readonly line: number
  readonly callee: string
  readonly receiverKind: ReceiverKind
  readonly receiverName: string | null
}

export interface ResolvedEdge {
  readonly targetId: number
  readonly tier: EdgeTier
  readonly rank: number
}

const stemOf = (p: string): string => {
  const ext = posix.extname(p)
  return ext ? p.slice(0, -ext.length) : p
}

/** Resolves relative import specifiers (`./x`, `../x.js`, Python `.mod` / `..pkg.mod`) against the indexed files. */
export class ImportPathResolver {
  private readonly byStem = new Map<string, string>()
  private readonly files: ReadonlySet<string>
  constructor(files: ReadonlySet<string>) {
    this.files = files
    for (const f of files) {
      const stem = stemOf(f)
      if (!this.byStem.has(stem)) this.byStem.set(stem, f)
      const base = posix.basename(stem)
      const dir = posix.dirname(stem)
      if (isPackageEntryStem(base) && !this.byStem.has(dir)) this.byStem.set(dir, f)
    }
  }

  resolve(fromRelPath: string, spec: string): string | null {
    if (!spec.startsWith('.')) return null
    const baseDir = posix.dirname(fromRelPath)
    let joined: string
    if (spec.startsWith('./') || spec.startsWith('../'))
      joined = posix.normalize(posix.join(baseDir, spec))
    else {
      let dots = 0
      while (dots < spec.length && spec[dots] === '.') dots++
      let dir = baseDir
      for (let i = 1; i < dots; i++) dir = posix.dirname(dir)
      const rest = spec.slice(dots).replaceAll('.', '/')
      joined = rest ? posix.normalize(posix.join(dir, rest)) : dir
    }
    if (this.files.has(joined)) return joined
    return this.byStem.get(joined) ?? this.byStem.get(stemOf(joined)) ?? null
  }
}

const key = (a: string | number, b: string | number): string => `${a}\0${b}`
function push<V>(m: Map<string, V[]>, k: string, v: V): void {
  const a = m.get(k)
  if (a) a.push(v)
  else m.set(k, [v])
}
function addTo<V>(m: Map<string, Set<V>>, k: string, v: V): void {
  const s = m.get(k)
  if (s) s.add(v)
  else m.set(k, new Set([v]))
}

export class CallResolver {
  private readonly defById = new Map<number, IndexedDef>()
  private readonly byFileName = new Map<string, IndexedDef[]>()
  private readonly byOwnerName = new Map<string, IndexedDef[]>()
  /** `name\0owned` -> non-local defs (persisted as `name_counts`). */
  readonly byNameOwned = new Map<string, IndexedDef[]>()
  private readonly heritageUp = new Map<string, Set<string>>()
  private readonly heritageDown = new Map<string, Set<string>>()
  private readonly bindingsByFileName = new Map<string, { scope: IndexedDef; typeHead: string }[]>()
  private readonly bindingsByOwnerName = new Map<string, Set<string>>()
  private readonly importsByFileBound = new Map<string, Set<number>>()
  private readonly supersCache = new Map<string, ReadonlySet<string>>()
  private readonly subsCache = new Map<string, ReadonlySet<string>>()

  addDef(d: IndexedDef): void {
    this.defById.set(d.id, d)
    push(this.byFileName, key(d.fid, d.name), d)
    if (d.owner) push(this.byOwnerName, key(d.owner, d.name), d)
    if (d.isLocal === 0) push(this.byNameOwned, key(d.name, d.owner ? 1 : 0), d)
  }

  def(id: number): IndexedDef {
    const d = this.defById.get(id)
    if (!d) throw new Error(`code-graph: unknown def id ${id}`)
    return d
  }

  addHeritage(typeName: string, superName: string): void {
    addTo(this.heritageUp, typeName, superName)
    addTo(this.heritageDown, superName, typeName)
  }

  addBinding(scopeId: number, name: string, typeHead: string): void {
    const scope = this.def(scopeId)
    push(this.bindingsByFileName, key(scope.fid, name), { scope, typeHead })
    addTo(this.bindingsByOwnerName, key(scope.owner ?? scope.name, name), typeHead)
  }

  addImport(fid: number, bound: string, resolvedFid: number): void {
    addTo(this.importsByFileBound, key(fid, bound), resolvedFid)
  }

  private closure(
    adj: Map<string, Set<string>>,
    cache: Map<string, ReadonlySet<string>>,
    start: string,
  ) {
    const hit = cache.get(start)
    if (hit) return hit
    const seen = new Set<string>()
    const q = [start]
    for (let cur = q.pop(); cur !== undefined; cur = q.pop()) {
      for (const nx of adj.get(cur) ?? []) {
        if (!seen.has(nx)) {
          seen.add(nx)
          q.push(nx)
        }
      }
    }
    cache.set(start, seen)
    return seen
  }

  /** Owner-scoped hits for `callee` on `owner`, its supertypes and its subtypes. */
  private ownerHits(owner: string, callee: string, tiers: readonly [EdgeTier, EdgeTier, EdgeTier]) {
    const hits: [number, EdgeTier][] = []
    for (const t of this.byOwnerName.get(key(owner, callee)) ?? []) hits.push([t.id, tiers[0]])
    for (const sup of this.closure(this.heritageUp, this.supersCache, owner)) {
      for (const t of this.byOwnerName.get(key(sup, callee)) ?? []) hits.push([t.id, tiers[1]])
    }
    for (const sub of this.closure(this.heritageDown, this.subsCache, owner)) {
      for (const t of this.byOwnerName.get(key(sub, callee)) ?? []) hits.push([t.id, tiers[2]])
    }
    return hits
  }

  private lexical(c: IndexedCall): [number, EdgeTier][] {
    const hits: [number, EdgeTier][] = []
    for (const t of this.byFileName.get(key(c.fid, c.callee)) ?? []) {
      const p = t.pid === null ? null : this.defById.get(t.pid)
      if (t.pid === null || (p && c.line >= p.startLine && c.line <= p.endLine))
        hits.push([t.id, 'lexical'])
    }
    return hits
  }

  private typed(
    c: IndexedCall,
    caller: IndexedDef | null,
    receiverName: string,
  ): [number, EdgeTier][] {
    const rTypes = new Set<string>()
    if (c.receiverKind === 'name') {
      for (const b of this.bindingsByFileName.get(key(c.fid, receiverName)) ?? []) {
        if (c.line >= b.scope.startLine && c.line <= b.scope.endLine) rTypes.add(b.typeHead)
      }
    } else if (caller?.owner) {
      for (const th of this.bindingsByOwnerName.get(key(caller.owner, receiverName)) ?? [])
        rTypes.add(th)
    }
    const hits: [number, EdgeTier][] = []
    for (const th of rTypes)
      hits.push(...this.ownerHits(th, c.callee, ['typed', 'typed-super', 'typed-sub']))
    if (hits.length === 0 && c.receiverKind === 'name') {
      for (const t of this.byOwnerName.get(key(receiverName, c.callee)) ?? [])
        hits.push([t.id, 'receiver-type'])
    }
    return hits
  }

  private imported(c: IndexedCall): [number, EdgeTier][] {
    const keyName = c.receiverKind === 'none' ? c.callee : c.receiverName
    const hits: [number, EdgeTier][] = []
    if (keyName === null) return hits
    for (const rfid of this.importsByFileBound.get(key(c.fid, keyName)) ?? []) {
      for (const t of this.byFileName.get(key(rfid, c.callee)) ?? []) {
        if (t.pid === null || t.owner === c.receiverName) hits.push([t.id, 'import'])
      }
    }
    return hits
  }

  private tiered(c: IndexedCall): [number, EdgeTier][] {
    const caller = c.cid === null ? null : this.def(c.cid)
    const k = c.receiverKind
    if (k === 'none') {
      const hits = this.lexical(c)
      if (hits.length > 0) return hits
    }
    if (k === 'self' && caller?.owner) {
      const hits = this.ownerHits(caller.owner, c.callee, ['self', 'self-super', 'self-sub'])
      if (hits.length > 0) return hits
    }
    if ((k === 'name' || k === 'self_field') && c.receiverName) {
      const hits = this.typed(c, caller, c.receiverName)
      if (hits.length > 0) return hits
    }
    if (k === 'none' || k === 'name') {
      const hits = this.imported(c)
      if (hits.length > 0) return hits
    }
    if (k === 'none' || k === 'self' || k === 'self_field') {
      const list = this.byNameOwned.get(key(c.callee, k === 'none' ? 0 : 1))
      if (list && list.length === 1) return [[list[0]!.id, 'name-unique']]
    }
    return []
  }

  /** Deduplicated edges for one call at its first resolving tier (empty = unresolved / ambiguous). */
  resolve(c: IndexedCall): ResolvedEdge[] {
    const uniq = new Map<number, EdgeTier>()
    for (const [tid, tier] of this.tiered(c)) if (!uniq.has(tid)) uniq.set(tid, tier)
    return [...uniq].map(([targetId, tier]) => ({ targetId, tier, rank: edgeRank(tier) }))
  }
}
