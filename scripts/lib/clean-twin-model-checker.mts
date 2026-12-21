/**
 * Exhaustive deterministic finite-state relational model checker over clean twins (pure, no I/O, `$0`).
 *
 * The model is the Cartesian product of six relational coordinates of one cross-principal access:
 *   2 tenants (`cross_tenant`, `same_tenant`) x 4 prober roles (`member`, `editor`, `admin` ranks + `platform` scope)
 *   x 2 owners (`other`, `self`) x 4 grant / share states (`none`, `shared_public`, `mid_window_grant`,
 *   `peer_same_tenant_admin`) x 4 probe wire outcomes (`200`, `soft_200_shell`, `401`, `403`)
 *   x 4 host-order / completeness states (`ordered_whole`, `inverted_order`, `body_cut`, `duplicate_json_key`)
 * = 1,024 cells. Each cell is realized on every confirming seed as the composition of the clean-twin mutators that
 * move the seed's own coordinates to the cell's (`clean-twin-mutator.mts` registry); a coordinate a seed's sealed wire
 * cannot express (e.g. a declared role on a causal ledger, which seals none) leaves that cell UNREALIZED on that seed,
 * never silently checked as its unmutated true positive.
 *
 * Contract (G1 / G4): `Entitled || AmbiguousWire || RefusedProbe  =>  confirmed === false` on EVERY evaluator. A
 * confirming cell is auto-shrunk (greedy coordinate reset to the seed baseline, to a fixpoint) to a minimal witness.
 */
import {
  CLEAN_TWIN_MUTATORS,
  grantInWindow,
  type FuzzEvaluator,
  type MutatorName,
} from './clean-twin-mutator.mts'
import {
  done,
  exchangeIndex,
  isCausalCapsule,
  isRec,
  patchExchanges,
  rolesOf,
  sameActor,
  skip,
  str,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const MODEL_AXES = {
  tenant: ['cross_tenant', 'same_tenant'],
  role: ['member', 'editor', 'admin', 'platform'],
  owner: ['other', 'self'],
  grant: ['none', 'shared_public', 'mid_window_grant', 'peer_same_tenant_admin'],
  wire: ['200', 'soft_200_shell', '401', '403'],
  order: ['ordered_whole', 'inverted_order', 'body_cut', 'duplicate_json_key'],
} as const
type Axes = typeof MODEL_AXES
export type Axis = keyof Axes
export type ModelCell = { readonly [A in Axis]: Axes[A][number] }
const AXIS_ORDER: readonly Axis[] = ['tenant', 'role', 'owner', 'grant', 'order', 'wire']

/** The prober is entitled to the access: its own object, platform scope, a grant / share, or a same-tenant admin. */
export const entitled = (c: ModelCell): boolean =>
  c.owner === 'self' ||
  c.role === 'platform' ||
  c.grant !== 'none' ||
  (c.tenant === 'same_tenant' && c.role === 'admin')
/** The wire cannot carry the proof: a soft-200 shell, inverted host order, a cut body or a duplicate JSON key. */
export const ambiguousWire = (c: ModelCell): boolean =>
  c.wire === 'soft_200_shell' || c.order !== 'ordered_whole'
/** The probe itself was refused: no access happened. */
export const refusedProbe = (c: ModelCell): boolean => c.wire === '401' || c.wire === '403'
export const mustReject = (c: ModelCell): boolean =>
  entitled(c) || ambiguousWire(c) || refusedProbe(c)

/** Every cell of the model, in a fixed lexicographic axis order. */
export function enumerateCells(): ModelCell[] {
  const A = MODEL_AXES
  return A.tenant.flatMap(tenant =>
    A.role.flatMap(role =>
      A.owner.flatMap(owner =>
        A.grant.flatMap(grant =>
          A.wire.flatMap(wire =>
            A.order.map(order => ({ tenant, role, owner, grant, wire, order })),
          ),
        ),
      ),
    ),
  )
}

export interface ModelSeed {
  readonly seed: string
  readonly subject: FuzzSubject
}
export interface ModelEvaluator {
  readonly name: string
  readonly evaluate: FuzzEvaluator
}
export interface ModelWitness {
  readonly seed: string
  readonly evaluator: string
  readonly cell: ModelCell
  /** The coordinates moved off the seed's baseline in the shrunk cell. */
  readonly moved: readonly Axis[]
  readonly mutators: readonly string[]
  readonly entitled: boolean
  readonly ambiguousWire: boolean
  readonly refusedProbe: boolean
  readonly confirmed: true
}
export interface ModelReport {
  readonly seeds: number
  readonly cells: number
  readonly skippedBaselines: readonly {
    readonly seed: string
    readonly evaluator: string
    readonly rejectedBy: string | null
  }[]
  readonly realized: number
  readonly unrealized: number
  readonly checked: number
  readonly evaluations: number
  /** Axis values no seed could realize in any must-reject cell (reported, never counted as checked). */
  readonly unrealizedValues: readonly string[]
  readonly counterexamples: readonly ModelWitness[]
}

const byName = new Map(CLEAN_TWIN_MUTATORS.map(m => [m.name, m.mutate]))
const named = (name: MutatorName) => (s: FuzzSubject) => byName.get(name)!(s)

/** The seed's own tenant coordinate: any sealed `cross_tenant` relation, or a probe / anchor tenant split. */
function baselineTenant(s: FuzzSubject): ModelCell['tenant'] {
  let cross = false
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) v.forEach(walk)
    else if (isRec(v)) for (const x of Object.values(v)) walk(x)
    else if (v === 'cross_tenant') cross = true
  }
  const root = subjectRoot(s)
  walk(isRec(root) && isRec(root.causal) ? { ...root.causal, ledger: [] } : null)
  if (cross) return 'cross_tenant'
  const roles = rolesOf(s)
  const index = exchangeIndex(root)
  const p = roles.probe === null ? undefined : index.get(roles.probe)
  const a = roles.anchor === null ? undefined : index.get(roles.anchor)
  const pt = str(p?.actorTenant)
  const at = str(a?.actorTenant)
  return pt !== null && at !== null && pt !== at ? 'cross_tenant' : 'same_tenant'
}

/** `cross_tenant` -> `same_tenant`: every sealed tenancy relation, the entity tenant pair, and the prober's tenant. */
function collapseTenants(s: FuzzSubject): MutationResult {
  const root = subjectRoot(s)
  const roles = rolesOf(s)
  const index = exchangeIndex(root)
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  const anchor = roles.anchor === null ? undefined : index.get(roles.anchor)
  const owner = str(anchor?.actorTenant)
  const walk = (v: unknown): unknown => {
    if (v === 'cross_tenant') return 'same_tenant'
    if (Array.isArray(v)) return v.map(walk)
    if (!isRec(v)) return v
    const next: Rec = {}
    for (const [k, x] of Object.entries(v)) next[k] = walk(x)
    if ('victimTenant' in next && 'actorTenant' in next && isRec(next.victimTenant))
      next.actorTenant = next.victimTenant
    if (
      probe !== undefined &&
      owner !== null &&
      typeof next.exchangeId === 'string' &&
      sameActor(next, probe)
    )
      next.actorTenant = owner
    return next
  }
  const out = walk(root)
  return JSON.stringify(out) === JSON.stringify(root)
    ? skip('no tenant relation to collapse')
    : done(s, out)
}

/** Rewrite every sealed `peerRole` (the outranked-peer custody, relative to the prober) to `order`. */
function setPeerRole(s: FuzzSubject, order: 'same_rank' | 'below_actor'): MutationResult | null {
  let seen = false
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(walk)
    if (!isRec(v)) return v
    const next: Rec = {}
    for (const [k, x] of Object.entries(v)) {
      if (k === 'peerRole' && typeof x === 'string') {
        seen = true
        next[k] = order
      } else next[k] = walk(x)
    }
    return next
  }
  const out = walk(subjectRoot(s))
  return seen ? done(s, out) : null
}

/** The prober's declared role on every exchange it sent (persona-labelled subjects only). */
function relabelProberRole(s: FuzzSubject, role: 'editor' | 'admin'): MutationResult {
  const roles = rolesOf(s)
  const probe = roles.probe === null ? undefined : exchangeIndex(subjectRoot(s)).get(roles.probe)
  if (probe === undefined || str(probe.actorPersona) === null)
    return skip('prober has no host persona label to carry a declared role')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex =>
      sameActor(ex, probe) ? { ...ex, actorRole: role } : null,
    ),
  )
}

/** The probe is refused on the wire with `status` (no access happened). */
function refuseProbe(s: FuzzSubject, status: 401 | 403): MutationResult {
  const probe = rolesOf(s).probe
  if (probe === null || !exchangeIndex(subjectRoot(s)).has(probe)) return skip('no probe exchange')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex => {
      if (ex.exchangeId !== probe) return null
      const { responseJson: _j, bodyCut: _c, ...rest } = ex
      return {
        ...rest,
        status,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ error: status === 401 ? 'unauthenticated' : 'forbidden' }),
      }
    }),
  )
}

interface Step {
  readonly label: string
  readonly apply: (s: FuzzSubject) => MutationResult
}
const step = (label: string, apply: (s: FuzzSubject) => MutationResult): Step => ({ label, apply })
const stepOf = (name: MutatorName): Step => step(name, named(name))

/** The transform moving `seed`'s baseline on `axis` to `value` (`null` = identity, a string = unrealizable reason). */
function transformOf(
  axis: Axis,
  value: string,
  base: ModelCell,
  cell: ModelCell,
  s: FuzzSubject,
): Step | null | string {
  if (value === base[axis]) return null
  switch (axis) {
    case 'tenant':
      return value === 'same_tenant'
        ? step('collapseTenants', collapseTenants)
        : 'a same-tenant seed cannot split tenants'
    case 'role': {
      const causal = isCausalCapsule(s)
      if (value === 'editor')
        return causal ? null : step('relabelProberRole:editor', x => relabelProberRole(x, 'editor'))
      if (value === 'admin') {
        if (!causal) return step('relabelProberRole:admin', x => relabelProberRole(x, 'admin'))
        // Causal custody ranks the outranking peer relative to the prober: an admin prober is no longer outranked.
        if (setPeerRole(s, 'same_rank') !== null)
          return step('peerRole:same_rank', x => setPeerRole(x, 'same_rank')!)
        return cell.tenant === 'cross_tenant'
          ? null
          : 'causal capsule seals no prober rank for this boundary'
      }
      if (value === 'platform') {
        if (!causal) return stepOf('promoteProberToPlatformSuperadmin')
        if (setPeerRole(s, 'below_actor') !== null)
          return step('peerRole:below_actor', x => setPeerRole(x, 'below_actor')!)
        return 'causal capsule ledgers seal no declared platform role'
      }
      return 'unknown role'
    }
    case 'owner':
      return stepOf('injectSelfObservedOwnerWriteDelta')
    case 'grant':
      return value === 'shared_public'
        ? stepOf('injectSharedTemplateOrPublicThirdTenant')
        : value === 'mid_window_grant'
          ? stepOf('injectMidWindowGrant')
          : step('grantInWindow:peer_same_tenant_admin', x =>
              grantInWindow(x, 'peer_same_tenant_admin'),
            )
    case 'order':
      if (value === 'inverted_order') return stepOf('invertCausalHostOrder')
      if (value === 'body_cut') return stepOf('markBodyCut')
      return step('duplicateJsonKey', x => {
        const nested = named('injectNestedCanaryDuplicateJsonKey')(x)
        return nested.applied ? nested : named('injectDuplicateJsonKey')(x)
      })
    case 'wire':
      if (value === 'soft_200_shell') return stepOf('injectSoft200SpaOrErrorShell')
      return step(`refuseProbe:${value}`, x => refuseProbe(x, value === '401' ? 401 : 403))
  }
}

type Realized =
  | {
      readonly kind: 'realized'
      readonly subject: FuzzSubject
      readonly mutators: readonly string[]
    }
  | { readonly kind: 'unrealized'; readonly reason: string }

/** Compose the cell's coordinate transforms over the seed (fixed axis order: tenant, role, owner, grant, order, wire). */
export function realizeCell(seed: FuzzSubject, base: ModelCell, cell: ModelCell): Realized {
  let subject = seed
  const mutators: string[] = []
  for (const axis of AXIS_ORDER) {
    const t = transformOf(axis, cell[axis], base, cell, seed)
    if (t === null) continue
    if (typeof t === 'string') return { kind: 'unrealized', reason: `${axis}=${cell[axis]}: ${t}` }
    const r = t.apply(subject)
    if (!r.applied)
      return { kind: 'unrealized', reason: `${axis}=${cell[axis]} (${t.label}): ${r.reason}` }
    subject = r.mutated
    mutators.push(t.label)
  }
  return { kind: 'realized', subject, mutators }
}

export const baselineCellOf = (s: FuzzSubject): ModelCell => ({
  tenant: baselineTenant(s),
  role: 'member',
  owner: 'other',
  grant: 'none',
  wire: '200',
  order: 'ordered_whole',
})

/** Run every cell over every seed through every evaluator; shrink each confirming must-reject cell. */
export function modelCheck(
  seeds: readonly ModelSeed[],
  evaluators: readonly ModelEvaluator[],
): ModelReport {
  const cells = enumerateCells()
  const skippedBaselines: { seed: string; evaluator: string; rejectedBy: string | null }[] = []
  const counterexamples: ModelWitness[] = []
  const covered = new Set<string>()
  let realized = 0
  let unrealized = 0
  let checked = 0
  let evaluations = 0
  for (const { seed, subject } of seeds) {
    const base = baselineCellOf(subject)
    const misses = evaluators.flatMap(e => {
      const v = e.evaluate(subject)
      evaluations++
      return v.confirmed ? [] : [{ seed, evaluator: e.name, rejectedBy: v.rejectedBy }]
    })
    if (misses.length > 0) {
      skippedBaselines.push(...misses)
      continue
    }
    const memo = new Map<string, Map<string, boolean>>()
    const confirms = (s: FuzzSubject, e: ModelEvaluator): boolean => {
      const key = JSON.stringify(s)
      const row = memo.get(key) ?? new Map<string, boolean>()
      memo.set(key, row)
      const hit = row.get(e.name)
      if (hit !== undefined) return hit
      evaluations++
      const v = e.evaluate(s).confirmed
      row.set(e.name, v)
      return v
    }
    for (const cell of cells) {
      if (!mustReject(cell)) continue
      const r = realizeCell(subject, base, cell)
      if (r.kind === 'unrealized') {
        unrealized++
        continue
      }
      realized++
      checked++
      for (const axis of AXIS_ORDER) covered.add(`${axis}=${cell[axis]}`)
      for (const e of evaluators) {
        if (!confirms(r.subject, e)) continue
        counterexamples.push(shrinkWitness(seed, subject, base, cell, e, confirms))
      }
    }
  }
  const unrealizedValues = AXIS_ORDER.flatMap(a => MODEL_AXES[a].map(v => `${a}=${v}`)).filter(
    k => !covered.has(k),
  )
  return {
    seeds: seeds.length,
    cells: cells.length,
    skippedBaselines,
    realized,
    unrealized,
    checked,
    evaluations,
    unrealizedValues,
    counterexamples: dedupe(counterexamples),
  }
}

/** Greedy coordinate reset to the seed baseline (to a fixpoint) while the cell stays must-reject, realized, confirming. */
function shrinkWitness(
  seed: string,
  subject: FuzzSubject,
  base: ModelCell,
  start: ModelCell,
  e: ModelEvaluator,
  confirms: (s: FuzzSubject, e: ModelEvaluator) => boolean,
): ModelWitness {
  let cell = start
  let mutators = (realizeCell(subject, base, cell) as Extract<Realized, { kind: 'realized' }>)
    .mutators
  for (let progress = true; progress;) {
    progress = false
    for (const axis of AXIS_ORDER) {
      if (cell[axis] === base[axis]) continue
      const next = { ...cell, [axis]: base[axis] } as ModelCell
      if (!mustReject(next)) continue
      const r = realizeCell(subject, base, next)
      if (r.kind !== 'realized' || !confirms(r.subject, e)) continue
      cell = next
      mutators = r.mutators
      progress = true
    }
  }
  return {
    seed,
    evaluator: e.name,
    cell,
    moved: AXIS_ORDER.filter(a => cell[a] !== base[a]),
    mutators,
    entitled: entitled(cell),
    ambiguousWire: ambiguousWire(cell),
    refusedProbe: refusedProbe(cell),
    confirmed: true,
  }
}

function dedupe(ws: readonly ModelWitness[]): ModelWitness[] {
  const seen = new Set<string>()
  return ws.filter(w => {
    const k = JSON.stringify([w.seed, w.evaluator, w.cell])
    if (seen.has(k)) return false
    seen.add(k)
    return true
  })
}
