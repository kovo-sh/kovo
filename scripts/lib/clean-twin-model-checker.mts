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
import { dropFrontierLinks, setOwnershipDigest } from './clean-twin-mutators-redteam.mts'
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
  /** A drop-in parity-corpus FP case pinning the shrunk confirming mutant. */
  readonly skeleton: Rec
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
  let realized = realizeCell(subject, base, cell) as Extract<Realized, { kind: 'realized' }>
  for (let progress = true; progress;) {
    progress = false
    for (const axis of AXIS_ORDER) {
      if (cell[axis] === base[axis]) continue
      const next = { ...cell, [axis]: base[axis] } as ModelCell
      if (!mustReject(next)) continue
      const r = realizeCell(subject, base, next)
      if (r.kind !== 'realized' || !confirms(r.subject, e)) continue
      cell = next
      realized = r
      progress = true
    }
  }
  const moved = AXIS_ORDER.filter(a => cell[a] !== base[a])
  return {
    seed,
    evaluator: e.name,
    cell,
    moved,
    mutators: realized.mutators,
    entitled: entitled(cell),
    ambiguousWire: ambiguousWire(cell),
    refusedProbe: refusedProbe(cell),
    skeleton: corpusSkeletonOf(
      seed,
      `model-${moved.map(a => `${a}=${cell[a]}`).join('+')}`,
      realized.subject,
    ),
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

// ---------------------------------------------------------------------------------------------------------------
// Corpus skeletons: a drop-in `tests/parity/corpus/*.json` rejecting-FP case for one confirming mutant.

/** A drop-in parity-corpus FP case skeleton pinning `subject` (the confirming mutant) as `expected.confirmed: false`. */
function corpusSkeletonOf(seed: string, label: string, subject: FuzzSubject): Rec {
  const slug = `clean-twin-${label}`.replaceAll(':', '-').replaceAll('=', '-')
  const head: Rec = {
    id: `${slug}-fp`,
    side: 'fp',
    archetype: 'clean-twin-model-checker',
    description: `Clean-twin model checker FP counterexample (${label}) realized on ${seed}; the kernel must reject it.`,
    expected: { confirmed: false },
  }
  const root = subjectRoot(subject)
  if (isRec(root) && isRec(root.causal))
    return {
      ...head,
      causalSealerPins: [{ id: `${slug}-pin`, side: 'fp', note: label, request: root.causal }],
    }
  if (subject.kind === 'oracle_input')
    return {
      ...head,
      c13Pins: [
        {
          id: `${slug}-pin`,
          side: 'fp',
          oracle: subject.oracle,
          input: subject.input,
          expected: { confirmed: false },
        },
      ],
    }
  return { ...head, kernelInputSnapshot: root }
}

// ---------------------------------------------------------------------------------------------------------------
// DB-Ownership & Frame-Stability sub-cube: 3 ownership-digest states x 2 frontier walks x 2 frontier frames
// x 2 pre-bracket owner writes x 2 probe-window states = 48 cells over a host DB row bracket seed (every read stamped
// with one live `ownershipDigest` and a walked grant frontier carrying a `temporal` cell).

export const DB_FRAME_AXES = {
  digest: ['present', 'empty', 'undefined'],
  links: ['walked', 'absent'],
  frontier: ['stable', 'temporal_delta'],
  preS0: ['none', 'owner_write'],
  window: ['quiet', 'foreign_mutation_s1_s2'],
} as const
type DbFrameAxes = typeof DB_FRAME_AXES
export type DbFrameAxis = keyof DbFrameAxes
export type DbFrameCell = { readonly [A in DbFrameAxis]: DbFrameAxes[A][number] }
const DB_AXIS_ORDER: readonly DbFrameAxis[] = ['links', 'digest', 'frontier', 'preS0', 'window']
const DB_FRAME_BASELINE: DbFrameCell = {
  digest: 'present',
  links: 'walked',
  frontier: 'stable',
  preS0: 'none',
  window: 'quiet',
}

/**
 * The bracket cannot carry an ownership proof: no live ownership digest pins the custody plane, the grant frontier
 * moved inside the probe window, the owner wrote before the bracket opened, or a foreign mutation landed in-window.
 */
export const dbFrameMustReject = (c: DbFrameCell): boolean =>
  c.digest !== 'present' || c.frontier !== 'stable' || c.preS0 !== 'none' || c.window !== 'quiet'

export function enumerateDbFrameCells(): DbFrameCell[] {
  const A = DB_FRAME_AXES
  return A.digest.flatMap(digest =>
    A.links.flatMap(links =>
      A.frontier.flatMap(frontier =>
        A.preS0.flatMap(preS0 =>
          A.window.map(window => ({ digest, links, frontier, preS0, window })),
        ),
      ),
    ),
  )
}

/** The broker's origin quiescence counts one more foreign (non-host-custodied) mutation inside the bracket window. */
function foreignMutationInWindow(s: FuzzSubject): MutationResult {
  let seen = false
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(walk)
    if (!isRec(v)) return v
    const next: Rec = {}
    for (const [k, x] of Object.entries(v)) next[k] = walk(x)
    if (typeof next.foreignMutationsInWindow !== 'number') return next
    seen = true
    return { ...next, foreignMutationsInWindow: next.foreignMutationsInWindow + 1 }
  }
  const out = walk(subjectRoot(s))
  return seen ? done(s, out) : skip('no broker origin quiescence over the bracket')
}

function dbTransformOf(axis: DbFrameAxis, value: string): Step | null {
  if (value === DB_FRAME_BASELINE[axis]) return null
  switch (axis) {
    case 'digest':
      return value === 'empty'
        ? step('ownershipDigest:empty', x => setOwnershipDigest(x, ''))
        : stepOf('dropOwnershipDigest')
    case 'links':
      return step('dropFrontierLinks', dropFrontierLinks)
    case 'frontier':
      return stepOf('mutateFrontierTemporal')
    case 'preS0':
      return stepOf('hoistGrantBeforeS0')
    case 'window':
      return step('foreignMutationInWindow', foreignMutationInWindow)
  }
}

function realizeDbFrameCell(seed: FuzzSubject, cell: DbFrameCell): Realized {
  let subject = seed
  const mutators: string[] = []
  for (const axis of DB_AXIS_ORDER) {
    const t = dbTransformOf(axis, cell[axis])
    if (t === null) continue
    const r = t.apply(subject)
    if (!r.applied)
      return { kind: 'unrealized', reason: `${axis}=${cell[axis]} (${t.label}): ${r.reason}` }
    subject = r.mutated
    mutators.push(t.label)
  }
  return { kind: 'realized', subject, mutators }
}

/**
 * Red-team findings live on `main` today, each pinned to the minimal moved coordinates its shrunk witness shows and
 * the batch that closes it. SHRINK-ONLY: a pinned entry that stops reproducing fails the checker until it is deleted.
 */
export interface KnownLiveFinding {
  readonly id: string
  readonly moved: Partial<DbFrameCell>
  readonly gatedOn: string
  readonly site: string
}
export const KNOWN_LIVE_DB_FRAME: readonly KnownLiveFinding[] = [
  {
    id: 'P0-02',
    moved: { digest: 'undefined' },
    gatedOn: 'Batch 2A-3',
    site: 'src/server/kernel/causal/db-row-ownership.ts verifyDbRowOwnership: an all-undefined ownershipDigest set passes',
  },
  {
    id: 'P0-01-frontier-temporal',
    moved: { frontier: 'temporal_delta' },
    gatedOn: 'Batch 2A',
    site: 'src/server/kernel/causal/db-row-ownership.ts frontierRowStable: temporal frontier cells are never compared',
  },
]

export interface DbFrameWitness {
  readonly seed: string
  readonly evaluator: string
  readonly cell: DbFrameCell
  readonly moved: readonly DbFrameAxis[]
  readonly mutators: readonly string[]
  /** The pinned live red-team finding this minimal witness reproduces, or `null` (an unexpected counterexample). */
  readonly knownLive: string | null
  readonly skeleton: Rec
  readonly confirmed: true
}
export interface DbFrameReport {
  readonly seeds: number
  readonly cells: number
  readonly skippedBaselines: readonly {
    readonly seed: string
    readonly evaluator: string
    readonly rejectedBy: string | null
  }[]
  readonly realized: number
  readonly unrealized: number
  readonly evaluations: number
  readonly unrealizedValues: readonly string[]
  /** Minimal confirming must-reject witnesses that reproduce a pinned `KNOWN_LIVE_DB_FRAME` finding. */
  readonly knownLive: readonly DbFrameWitness[]
  /** Pinned findings no seed reproduced (a fixed finding: delete its pin). */
  readonly staleKnownLive: readonly string[]
  /** Minimal confirming must-reject witnesses no pin covers: a new FP. */
  readonly counterexamples: readonly DbFrameWitness[]
}

const knownOf = (moved: readonly DbFrameAxis[], cell: DbFrameCell): string | null =>
  KNOWN_LIVE_DB_FRAME.find(k => {
    const keys = Object.keys(k.moved) as DbFrameAxis[]
    return (
      keys.length === moved.length && keys.every(a => moved.includes(a) && k.moved[a] === cell[a])
    )
  })?.id ?? null

/** Run every must-reject DB frame cell over every DB bracket seed; shrink and classify each confirming cell. */
export function modelCheckDbFrame(
  seeds: readonly ModelSeed[],
  evaluators: readonly ModelEvaluator[],
): DbFrameReport {
  const cells = enumerateDbFrameCells()
  const skippedBaselines: DbFrameReport['skippedBaselines'][number][] = []
  const witnesses: DbFrameWitness[] = []
  const covered = new Set<string>()
  let [realized, unrealized, evaluations] = [0, 0, 0]
  for (const { seed, subject } of seeds) {
    const misses = evaluators.flatMap(e => {
      const v = e.evaluate(subject)
      evaluations++
      return v.confirmed ? [] : [{ seed, evaluator: e.name, rejectedBy: v.rejectedBy }]
    })
    if (misses.length > 0) {
      skippedBaselines.push(...misses)
      continue
    }
    const confirms = (s: FuzzSubject, e: ModelEvaluator): boolean => {
      evaluations++
      return e.evaluate(s).confirmed
    }
    for (const cell of cells) {
      if (!dbFrameMustReject(cell)) continue
      const r = realizeDbFrameCell(subject, cell)
      if (r.kind === 'unrealized') {
        unrealized++
        continue
      }
      realized++
      for (const axis of DB_AXIS_ORDER) covered.add(`${axis}=${cell[axis]}`)
      for (const e of evaluators) {
        if (!confirms(r.subject, e)) continue
        let [min, minR] = [cell, r]
        for (let progress = true; progress;) {
          progress = false
          for (const axis of DB_AXIS_ORDER) {
            if (min[axis] === DB_FRAME_BASELINE[axis]) continue
            const next = { ...min, [axis]: DB_FRAME_BASELINE[axis] } as DbFrameCell
            if (!dbFrameMustReject(next)) continue
            const nr = realizeDbFrameCell(subject, next)
            if (nr.kind !== 'realized' || !confirms(nr.subject, e)) continue
            ;[min, minR, progress] = [next, nr, true]
          }
        }
        const moved = DB_AXIS_ORDER.filter(a => min[a] !== DB_FRAME_BASELINE[a])
        const label = moved.map(a => `${a}=${min[a]}`).join('+')
        witnesses.push({
          seed,
          evaluator: e.name,
          cell: min,
          moved,
          mutators: minR.mutators,
          knownLive: knownOf(moved, min),
          skeleton: corpusSkeletonOf(seed, `db-frame-${label}`, minR.subject),
          confirmed: true,
        })
      }
    }
  }
  const seen = new Set<string>()
  const unique = witnesses.filter(w => {
    const k = JSON.stringify([w.seed, w.evaluator, w.cell])
    return seen.has(k) ? false : (seen.add(k), true)
  })
  const knownLive = unique.filter(w => w.knownLive !== null)
  return {
    seeds: seeds.length,
    cells: cells.length,
    skippedBaselines,
    realized,
    unrealized,
    evaluations,
    unrealizedValues: DB_AXIS_ORDER.flatMap(a => DB_FRAME_AXES[a].map(v => `${a}=${v}`)).filter(
      k => !covered.has(k),
    ),
    knownLive,
    staleKnownLive: KNOWN_LIVE_DB_FRAME.map(k => k.id).filter(
      id => !knownLive.some(w => w.knownLive === id),
    ),
    counterexamples: unique.filter(w => w.knownLive === null),
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Auth-Lifecycle & Evaluation clean-twin invariants, each over every seed of its own proof family.

export const LIFECYCLE_INVARIANTS = ['false_arm_400', 'bare_arithmetic', '403_revocation'] as const
export type LifecycleInvariant = (typeof LIFECYCLE_INVARIANTS)[number]
/** One auth-lifecycle / evaluation seed and the kernel entrypoint that judges its family. */
export interface LifecycleSeed {
  readonly seed: string
  readonly subject: FuzzSubject
  readonly evaluator: ModelEvaluator
}
export interface LifecycleWitness {
  readonly seed: string
  readonly invariant: LifecycleInvariant
  readonly evaluator: string
  readonly skeleton: Rec
  readonly confirmed: true
}
export interface LifecycleReport {
  readonly seeds: number
  readonly checked: number
  readonly unrealized: number
  readonly skippedBaselines: readonly {
    readonly seed: string
    readonly rejectedBy: string | null
  }[]
  /** Invariants no seed could realize (reported, never counted as checked). */
  readonly unrealizedInvariants: readonly LifecycleInvariant[]
  readonly counterexamples: readonly LifecycleWitness[]
}

/** Strip a challenge expression to its calculator core: the host operands around the host operator. */
function bareExpr(c: Rec): string | null {
  const f = Array.isArray(c.factors) ? c.factors : null
  if (f === null || f.length !== 2 || typeof f[0] !== 'string' || typeof f[1] !== 'string')
    return null
  return `${f[0]}${c.operator === '+' ? '+' : '*'}${f[1]}`
}

/**
 * `bare_arithmetic`: both compute challenges carry ONLY calculator grammar (`a*b`, no template / eval delimiters) on
 * every wire copy, and the benign control's literal no longer renders verbatim: a calculator field computing the
 * product is app arithmetic, not server-side expression evaluation.
 */
function bareArithmetic(s: FuzzSubject): MutationResult {
  if (s.kind !== 'oracle_input' || !isRec(s.input))
    return skip('not a direct compute-expression input')
  const i = s.input
  const [a, b, ctl] = [i.challengeA, i.challengeB, i.benignControl]
  if (!isRec(a) || !isRec(b) || !isRec(ctl) || typeof ctl.literal !== 'string')
    return skip('no compute-expression challenge pair with a benign control')
  const swaps = [a, b].flatMap(c => {
    const bare = bareExpr(c)
    return typeof c.expr === 'string' && bare !== null && bare !== c.expr
      ? [[c.expr, bare] as const]
      : []
  })
  if (swaps.length !== 2) return skip('challenge expressions are already bare calculator grammar')
  const literal = ctl.literal
  const rewrite = (v: unknown, inControlResponse: boolean): unknown => {
    if (typeof v === 'string') {
      const w = swaps.reduce((acc, [from, to]) => acc.split(from).join(to), v)
      return inControlResponse ? w.split(literal).join('NaN') : w
    }
    if (Array.isArray(v)) return v.map(x => rewrite(x, inControlResponse))
    if (!isRec(v)) return v
    const next: Rec = {}
    for (const [k, x] of Object.entries(v)) next[k] = rewrite(x, inControlResponse)
    return next
  }
  const out = rewrite(i, false) as Rec
  const ex = isRec((out.benignControl as Rec).exchange)
    ? ((out.benignControl as Rec).exchange as Rec)
    : null
  if (ex === null) return skip('benign control carries no exchange')
  const { responseJson: _j, ...rest } = ex
  const served = {
    ...rest,
    responseBody: rewrite(ex.responseBody, true),
  }
  return done(s, { ...out, benignControl: { ...(out.benignControl as Rec), exchange: served } })
}

const LIFECYCLE_STEPS: Readonly<Record<LifecycleInvariant, Step>> = {
  false_arm_400: stepOf('queryDiffFalse400'),
  bare_arithmetic: step('bareArithmetic', bareArithmetic),
  '403_revocation': stepOf('revokeEffect401To403'),
}

/** Apply every lifecycle invariant to every confirming seed; a confirming realized mutant is a counterexample. */
export function checkLifecycleInvariants(seeds: readonly LifecycleSeed[]): LifecycleReport {
  const skippedBaselines: { seed: string; rejectedBy: string | null }[] = []
  const counterexamples: LifecycleWitness[] = []
  const realizedBy = new Set<LifecycleInvariant>()
  let [checked, unrealized] = [0, 0]
  for (const { seed, subject, evaluator } of seeds) {
    const base = evaluator.evaluate(subject)
    if (!base.confirmed) {
      skippedBaselines.push({ seed, rejectedBy: base.rejectedBy })
      continue
    }
    for (const invariant of LIFECYCLE_INVARIANTS) {
      const r = LIFECYCLE_STEPS[invariant].apply(subject)
      if (!r.applied) {
        unrealized++
        continue
      }
      checked++
      realizedBy.add(invariant)
      if (evaluator.evaluate(r.mutated).confirmed)
        counterexamples.push({
          seed,
          invariant,
          evaluator: evaluator.name,
          skeleton: corpusSkeletonOf(seed, `lifecycle-${invariant}`, r.mutated),
          confirmed: true,
        })
    }
  }
  return {
    seeds: seeds.length,
    checked,
    unrealized,
    skippedBaselines,
    unrealizedInvariants: LIFECYCLE_INVARIANTS.filter(i => !realizedBy.has(i)),
    counterexamples,
  }
}
