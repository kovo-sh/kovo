// @kernel
/**
 * C59 W2-K4A — K3 capability-lattice closure parity.
 *
 * `buildCapabilityLattice` closes direct `p ≺ q` edges through the shared BFS `reachable` primitive (the same
 * solver `scoped-capability-lattice.ts` uses) instead of the retired Floyd–Warshall matrix loop. This suite freezes the
 * retired closure as a reference oracle and proves byte-identical principals + dominance sets (and per-pair
 * `assessCapabilityDominance` verdicts) across seeded random, ranked-with-noise, cyclic, and oversized topologies.
 * Pure behavioral suite: zero source-text reads.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/index.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
  type CapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'
import { assessScopedCapabilityDominance } from '../src/server/kernel/support/scoped-capability-lattice.ts'

type Outcome = 'success' | 'denied' | 'unstable' | 'neutral'
interface Cell {
  readonly tenant: string
  readonly op: number
  readonly obj: number
  readonly actor: string
  readonly outcome: Outcome
}

const ORIGIN = 'https://app.example.test'
const SEP = '\u0000'
const MAX_PRINCIPALS = 64

function rng(seed: number): () => number {
  let s = seed >>> 0
  return () => {
    s = (s + 0x6d2b79f5) >>> 0
    let t = s
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/** One real builder fact; each cell overrides only the fields the lattice reads (a REST cell never reads its body). */
const BASE_FACT = buildEvidenceFactGraph({
  exchanges: [
    { exchangeId: 'x0', seq: 0, origin: ORIGIN, method: 'GET', pathAndQuery: '/', status: 200 },
  ],
}).exchanges[0]!

function toFact(c: Cell, seq: number): CapabilityFact {
  const path = `/api/op${c.op}/obj${c.obj}`
  return {
    ...BASE_FACT,
    exchangeId: `x${seq}`,
    seq,
    origin: ORIGIN,
    transport: 'rest',
    operationKey: `GET /api/op${c.op}/{id}`,
    pathAndQuery: path,
    isReadOperation: true,
    canonicalActor: c.actor,
    tenant: c.tenant,
    status: c.outcome === 'denied' ? 403 : c.outcome === 'neutral' ? 404 : 200,
    semanticOutcome:
      c.outcome === 'denied' ? 'denied' : c.outcome === 'neutral' ? 'not_found' : 'ok',
    hasTypedDenialError: false,
    isSubstantive: c.outcome === 'success' || c.outcome === 'unstable',
    requestJson: null,
    requestBody: null,
    responseJson: c.outcome === 'denied' ? null : { id: c.obj },
    hostOrder: null,
    replayVerified: c.outcome === 'unstable' ? false : null,
  }
}

interface Stats {
  s: number
  d: number
  u: number
}
const pureDenied = (st: Stats | undefined): boolean => Boolean(st && st.d > 0 && !st.s && !st.u)
const pureSuccess = (st: Stats | undefined): boolean => Boolean(st && st.s > 0 && !st.d && !st.u)
// R3-05 r305-qa-05ed: the veto graph reads each witness cell under its most permissive `unstable` resolution.
const mayPureDenied = (st: Stats | undefined): boolean => Boolean(st && !st.s && st.d + st.u > 0)
const mayPureServed = (st: Stats | undefined): boolean => Boolean(st && !st.d && st.s + st.u > 0)

function closure(direct: boolean[][]): boolean[][] {
  const n = direct.length,
    reach = direct.map(row => [...row])
  for (let k = 0; k < n; k += 1)
    for (let i = 0; i < n; i += 1) {
      if (!reach[i]![k]) continue
      for (let j = 0; j < n; j += 1) if (reach[k]![j]) reach[i]![j] = true
    }
  return reach
}

interface RefTenant {
  principals: string[]
  /** Credit closure, poisoned by veto-graph cycles (R3-05 r305-qa-05ed credit / veto split). */
  dom: string[]
  /** Frozen pre-split dominance: poisoned by credit-graph cycles only. */
  legacy: string[]
  decisive: boolean
}

/** Frozen pre-W2-K4A reference: cell tally + Floyd–Warshall closure, poisoned cycles, counter-pruned edges. */
function referenceLattice(cells: readonly Cell[]): Map<string, RefTenant> {
  const byTenant = new Map<string, Cell[]>()
  for (const c of cells) {
    if (c.outcome === 'neutral') continue
    byTenant.set(c.tenant, [...(byTenant.get(c.tenant) ?? []), c])
  }
  const out = new Map<string, RefTenant>()
  for (const [tenant, rows] of byTenant) {
    const decisive = rows.every(c => c.outcome !== 'unstable')
    const op = new Map<string, Map<string, Stats>>(),
      exact = new Map<string, Map<string, Stats>>()
    const tally = (m: Map<string, Map<string, Stats>>, k: string, c: Cell): void => {
      const by = m.get(k) ?? new Map<string, Stats>()
      m.set(k, by)
      const st = by.get(c.actor) ?? { s: 0, d: 0, u: 0 }
      by.set(c.actor, st)
      if (c.outcome === 'success') st.s += 1
      else if (c.outcome === 'denied') st.d += 1
      else st.u += 1
    }
    for (const c of rows) {
      tally(op, `${c.op}`, c)
      tally(exact, `${c.op}/${c.obj}`, c)
    }
    const principals = [...new Set(rows.map(c => c.actor))].sort()
    const n = principals.length
    if (n > MAX_PRINCIPALS) {
      out.set(tenant, { principals, dom: [], legacy: [], decisive })
      continue
    }
    const idx = new Map(principals.map((p, i) => [p, i] as const))
    const witness = principals.map(() => new Array<boolean>(n).fill(false))
    const counter = principals.map(() => new Array<boolean>(n).fill(false))
    const confirmed = principals.map(() => new Array<boolean>(n).fill(false))
    const veto = principals.map(() => new Array<boolean>(n).fill(false))
    for (const by of op.values())
      for (const [p, sp] of by)
        for (const [q, sq] of by) {
          // pmr-5b283de37076 review: an `unstable` tally may be either outcome (both counter sides).
          if (p !== q && sp.s + sp.u > 0 && sq.d + sq.u > 0)
            counter[idx.get(p)!]![idx.get(q)!] = true
          if (p !== q && sp.s > 0 && sq.d > 0) confirmed[idx.get(p)!]![idx.get(q)!] = true
        }
    for (const [k, by] of exact) {
      const opStats = op.get(k.split('/')[0]!)!
      for (const [p, sp] of by)
        for (const [q, sq] of by) {
          if (p === q) continue
          const i = idx.get(p)!,
            j = idx.get(q)!
          if (pureDenied(sp) && pureDenied(opStats.get(p)))
            if (pureSuccess(sq) && pureSuccess(opStats.get(q))) witness[i]![j] = true
          if (mayPureDenied(sp) && mayPureDenied(opStats.get(p)))
            if (mayPureServed(sq) && mayPureServed(opStats.get(q)) && !confirmed[i]![j])
              veto[i]![j] = true
        }
    }
    const reach = closure(
      principals.map((_, i) =>
        principals.map((__, j) => i !== j && witness[i]![j]! && !counter[i]![j]!),
      ),
    )
    const vetoReach = closure(veto)
    const pairs = (poisoned: (i: number) => boolean): string[] => {
      const dom: string[] = []
      for (let i = 0; i < n; i += 1)
        for (let j = 0; j < n; j += 1)
          if (i !== j && reach[i]![j] && !counter[i]![j] && !poisoned(i) && !poisoned(j))
            dom.push(`${principals[i]}${SEP}${principals[j]}`)
      return dom.sort()
    }
    const dom = pairs(i => vetoReach[i]![i]!),
      legacy = pairs(i => reach[i]![i]!)
    out.set(tenant, { principals, dom, legacy, decisive })
  }
  return out
}

function assertParity(cells: readonly Cell[], label: string): number {
  const facts = cells.map((c, i) => toFact(c, i + 1))
  const got = buildCapabilityLattice(facts),
    want = referenceLattice(cells)
  assert.deepEqual([...got.tenants.keys()].sort(), [...want.keys()].sort(), `${label}: tenants`)
  let edges = 0
  for (const [tenant, ref] of want) {
    const t = got.tenants.get(tenant)!
    assert.deepEqual([...t.principals], ref.principals, `${label}: principals ${tenant}`)
    assert.deepEqual([...t.dominance].sort(), ref.dom, `${label}: dominance ${tenant}`)
    // Ambiguity monotonicity: the veto split only ever drops legacy dominance, and never on decisive cells.
    const legacy = new Set(ref.legacy)
    assert.ok(
      ref.dom.every(e => legacy.has(e)),
      `${label}: split dominance within legacy ${tenant}`,
    )
    if (ref.decisive) assert.deepEqual(ref.dom, ref.legacy, `${label}: decisive parity ${tenant}`)
    const domSet = new Set(ref.dom)
    for (const p of ref.principals)
      for (const q of ref.principals)
        assert.equal(
          assessCapabilityDominance(got, tenant, p, q),
          p !== q && domSet.has(`${p}${SEP}${q}`),
          `${label}: assess ${tenant} ${p}<${q}`,
        )
    edges += ref.dom.length
  }
  return edges
}

const OUTCOMES: readonly Outcome[] = ['success', 'denied', 'unstable', 'neutral']

function uniformCells(r: () => number): Cell[] {
  const cells: Cell[] = [],
    tenants = 1 + Math.floor(r() * 2)
  for (let t = 0; t < tenants; t += 1) {
    const actors = 2 + Math.floor(r() * 6),
      ops = 1 + Math.floor(r() * 5)
    for (let o = 0; o < ops; o += 1)
      for (let j = 0; j < 1 + Math.floor(r() * 3); j += 1)
        for (let a = 0; a < actors; a += 1)
          for (let k = Math.floor(r() * 3); k > 0; k -= 1)
            cells.push({
              tenant: `t${t}`,
              op: o,
              obj: j,
              actor: `p${a}`,
              outcome: OUTCOMES[Math.floor(r() * 4)]!,
            })
  }
  return cells
}

/** Ranked principals (op succeeds iff rank >= threshold) with flip/unstable noise: chains, ties, and counter cycles. */
function rankedCells(r: () => number, noise: number): Cell[] {
  const cells: Cell[] = [],
    actors = 2 + Math.floor(r() * 9),
    ranks = Array.from({ length: actors }, () => Math.floor(r() * 5))
  for (let o = 0; o < 2 + Math.floor(r() * 7); o += 1) {
    const threshold = Math.floor(r() * 6)
    for (let j = 0; j < 1 + Math.floor(r() * 2); j += 1)
      for (let a = 0; a < actors; a += 1) {
        if (r() < 0.2) continue
        let outcome: Outcome = ranks[a]! >= threshold ? 'success' : 'denied'
        const x = r()
        if (x < noise) outcome = outcome === 'success' ? 'denied' : 'success'
        else if (x < noise * 1.5) outcome = r() < 0.5 ? 'unstable' : 'neutral'
        cells.push({ tenant: 't0', op: o, obj: j, actor: `p${a}`, outcome })
      }
  }
  return cells
}

test('W2-K4A: BFS closure matches the frozen Floyd–Warshall reference on 600 seeded uniform topologies', () => {
  for (let seed = 1; seed <= 600; seed += 1)
    assertParity(uniformCells(rng(seed)), `uniform#${seed}`)
})

test('W2-K4A: BFS closure matches the reference on ranked chains with flip / unstable noise', () => {
  let edges = 0
  for (let seed = 1; seed <= 600; seed += 1) {
    const r = rng(0x5eed0000 + seed)
    edges += assertParity(rankedCells(r, [0, 0.03, 0.1, 0.25][seed % 4]!), `ranked#${seed}`)
  }
  assert.ok(
    edges > 500,
    `ranked topologies must exercise non-trivial dominance (got ${edges} edges)`,
  )
})

test('W2-K4A: witness cycles poison every member while an acyclic tail still dominates', () => {
  // p0 ≺ p1 ≺ p2 ≺ p0 (cycle via distinct ops, no counters inside an op), plus p3 ≺ p4 clean.
  const pair = (op: number, lo: string, hi: string): Cell[] => [
    { tenant: 't0', op, obj: 0, actor: lo, outcome: 'denied' },
    { tenant: 't0', op, obj: 0, actor: hi, outcome: 'success' },
  ]
  const cells = [
    ...pair(0, 'p0', 'p1'),
    ...pair(1, 'p1', 'p2'),
    ...pair(2, 'p2', 'p0'),
    ...pair(3, 'p3', 'p4'),
  ]
  assertParity(cells, 'cycle')
  const lat = buildCapabilityLattice(cells.map((c, i) => toFact(c, i + 1)))
  assert.deepEqual([...lat.tenants.get('t0')!.dominance], [`p3${SEP}p4`])
})

test('W2-K4A: an inferred transitive edge contradicted by a counter cell is pruned', () => {
  // p0 ≺ p1 ≺ p2, but op 2 shows p0 succeeding where p2 is denied (counter p0→p2); p2's op-2 success on another
  // object keeps op 2 impure for p2, so it is not also a reverse p2 ≺ p0 witness (which would poison a cycle).
  const cells: Cell[] = [
    { tenant: 't0', op: 0, obj: 0, actor: 'p0', outcome: 'denied' },
    { tenant: 't0', op: 0, obj: 0, actor: 'p1', outcome: 'success' },
    { tenant: 't0', op: 1, obj: 0, actor: 'p1', outcome: 'denied' },
    { tenant: 't0', op: 1, obj: 0, actor: 'p2', outcome: 'success' },
    { tenant: 't0', op: 2, obj: 0, actor: 'p0', outcome: 'success' },
    { tenant: 't0', op: 2, obj: 0, actor: 'p2', outcome: 'denied' },
    { tenant: 't0', op: 2, obj: 1, actor: 'p2', outcome: 'success' },
  ]
  assertParity(cells, 'counter-pruned')
  const lat = buildCapabilityLattice(cells.map((c, i) => toFact(c, i + 1)))
  assert.equal(assessCapabilityDominance(lat, 't0', 'p0', 'p2'), false)
  assert.equal(assessCapabilityDominance(lat, 't0', 'p0', 'p1'), true)
})

test('W2-K4A: oversized principal sets fail closed to an empty lattice on both solvers', () => {
  const cells: Cell[] = []
  for (let a = 0; a <= MAX_PRINCIPALS; a += 1)
    cells.push({
      tenant: 't0',
      op: 0,
      obj: 0,
      actor: `p${String(a).padStart(3, '0')}`,
      outcome: a ? 'success' : 'denied',
    })
  assertParity(cells, 'oversized')
  assert.equal(
    buildCapabilityLattice(cells.map((c, i) => toFact(c, i + 1))).tenants.get('t0')!.dominance.size,
    0,
  )
})

interface MutualCounterCase {
  readonly expected: { readonly confirmed: boolean }
  readonly personas: ReadonlyArray<{ readonly handle: string; readonly tenant: string }>
  readonly exchanges: ReadonlyArray<{
    readonly id: string
    readonly arm: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string
    readonly status: number
    readonly body: string
    readonly requestJson?: unknown
  }>
  readonly c59Pins: {
    readonly inferior: string
    readonly superior: string
    readonly scope: string
    readonly expectedRejectedBy: string
  }
}
const MUTUAL_COUNTER_ID = 'c59-w2-k4a-tenant-global-mutual-counter-veto-fp'
const mutualCase = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${MUTUAL_COUNTER_ID}.json`, import.meta.url), 'utf8'),
) as MutualCounterCase

/** Delegated `tenant_global` verdict over the case's pre-probe facts (`drop` removes exchanges). */
function tenantGlobalVerdict(
  drop: readonly string[] = [],
  c: MutualCounterCase = mutualCase,
  pair: { readonly inferior: string; readonly superior: string } = c.c59Pins,
): string | null {
  const tenantOf = new Map(c.personas.map(p => [p.handle, p.tenant]))
  const exchanges = c.exchanges
    .filter(ex => ex.arm !== 'probe' && !drop.includes(ex.id))
    .map((ex, i) => ({
      exchangeId: ex.id,
      seq: i + 1,
      origin: ORIGIN,
      method: ex.method,
      pathAndQuery: ex.pathAndQuery,
      actorPersona: ex.persona,
      tenant: tenantOf.get(ex.persona)!,
      status: ex.status,
      responseJson: JSON.parse(ex.body),
      requestHeaders: { authorization: `Bearer tok-${ex.persona}` },
      ...(ex.requestJson === undefined ? {} : { requestJson: ex.requestJson }),
    }))
  const facts = [...buildEvidenceFactGraph({ exchanges }).exchanges]
  const { inferior, superior } = pair,
    tenant = tenantOf.get(inferior)!
  const lattice = buildCapabilityLattice(facts)
  const out = assessScopedCapabilityDominance({
    facts,
    tenant,
    inferior,
    superior,
    scope: { kind: 'tenant_global' },
    superiorIds: [],
    inferiorEntitledIds: [],
  })
  assert.equal(out.ok, assessCapabilityDominance(lattice, tenant, inferior, superior))
  assert.equal(assessCapabilityDominance(lattice, tenant, superior, inferior), false)
  return out.ok ? null : out.rejectedBy
}

test(`W2-K4A FP corpus pin ${MUTUAL_COUNTER_ID}: delegated tenant_global mutual counters veto dominance`, () => {
  assert.equal(mutualCase.expected.confirmed, false)
  assert.equal(mutualCase.c59Pins.scope, 'tenant_global')
  assert.equal(tenantGlobalVerdict(), mutualCase.c59Pins.expectedRejectedBy)
  // Control: the veto IS the a->b export counter (no cycle poisons the edge once it is gone).
  assert.equal(tenantGlobalVerdict(['a_export']), null)
  // Control: without p_b9c2's other export the reverse witness closes a cycle, which also rejects.
  assert.equal(tenantGlobalVerdict(['b_export_other']), 'not_dominated')
})

const TRANSITIVE_ID = 'r305-c59-w2-k4a-transitive-counter-pruned-dominance-fp'
const transitiveCase = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${TRANSITIVE_ID}.json`, import.meta.url), 'utf8'),
) as MutualCounterCase & { readonly c59Pins: { readonly middle: string } }

test(`R3-05 review pin ${TRANSITIVE_ID}: a counter cell vetoes a two-hop inferred tenant_global edge`, () => {
  const { inferior, middle, superior } = transitiveCase.c59Pins
  assert.equal(transitiveCase.expected.confirmed, false)
  assert.equal(transitiveCase.c59Pins.scope, 'tenant_global')
  assert.equal(tenantGlobalVerdict([], transitiveCase), transitiveCase.c59Pins.expectedRejectedBy)
  // The chain itself is live: both witnessed hops dominate, so the closure does reach the superior.
  assert.equal(tenantGlobalVerdict([], transitiveCase, { inferior, superior: middle }), null)
  assert.equal(tenantGlobalVerdict([], transitiveCase, { inferior: middle, superior }), null)
  // Control: the veto IS the export counter (the inferred edge dominates once it is gone).
  assert.equal(tenantGlobalVerdict(['c_export'], transitiveCase), null)
  // Control: without the superior's other export the reverse witness closes a 3-cycle that poisons every edge.
  assert.equal(tenantGlobalVerdict(['s_export_other'], transitiveCase), 'not_dominated')
  assert.equal(
    tenantGlobalVerdict(['s_export_other'], transitiveCase, { inferior, superior: middle }),
    'not_dominated',
  )
})
