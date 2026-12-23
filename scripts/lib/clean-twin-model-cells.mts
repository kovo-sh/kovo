/**
 * The relational cells of one cross-principal access, realized on a confirming corpus seed (pure, no I/O): the anchors of
 * the Tier-B axiom check (`clean-twin-tierb-axioms.mts`) and the baseline the seed picker classes seeds by
 * (`clean-twin-corpus-seeds.mts`). A leaf: it imports neither.
 *
 * A cell is six coordinates (`MODEL_AXES`): tenant, prober role, owner, grant / share, probe wire outcome and host order /
 * completeness. It is realized as the composition of the clean-twin mutators that move the seed's own coordinates to the
 * cell's; a coordinate the seed's sealed wire cannot express (e.g. a declared role on a causal ledger, which seals none)
 * leaves the cell UNREALIZED, never silently the unmutated true positive.
 *
 * `mustReject` (G1 / G4): an entitled prober, an ambiguous wire or a refused probe never confirms.
 */
import {
  CLEAN_TWIN_MUTATORS,
  type FuzzEvaluator,
  grantInWindow,
  type MutatorName,
} from './clean-twin-mutator.mts'
import {
  done,
  exchangeIndex,
  type FuzzSubject,
  isCausalCapsule,
  isRec,
  type MutationResult,
  patchExchanges,
  type Rec,
  rolesOf,
  sameActor,
  skip,
  str,
  subjectRoot,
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
const entitled = (c: ModelCell): boolean =>
  c.owner === 'self' ||
  c.role === 'platform' ||
  c.grant !== 'none' ||
  (c.tenant === 'same_tenant' && c.role === 'admin')
/** The wire cannot carry the proof: a soft-200 shell, inverted host order, a cut body or a duplicate JSON key. */
const ambiguousWire = (c: ModelCell): boolean =>
  c.wire === 'soft_200_shell' || c.order !== 'ordered_whole'
/** The probe itself was refused: no access happened. */
const refusedProbe = (c: ModelCell): boolean => c.wire === '401' || c.wire === '403'
export const mustReject = (c: ModelCell): boolean =>
  entitled(c) || ambiguousWire(c) || refusedProbe(c)

export interface ModelSeed {
  readonly seed: string
  readonly subject: FuzzSubject
}
export interface ModelEvaluator {
  readonly name: string
  readonly evaluate: FuzzEvaluator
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
      // A causal capsule seals no declared prober role: an unsealed role move is unrealized, never an identity.
      if (value === 'editor')
        return causal
          ? 'causal capsule seals no declared prober role'
          : step('relabelProberRole:editor', x => relabelProberRole(x, 'editor'))
      if (value === 'admin') {
        if (!causal) return step('relabelProberRole:admin', x => relabelProberRole(x, 'admin'))
        // Causal custody ranks the outranking peer relative to the prober: an admin prober is no longer outranked.
        if (setPeerRole(s, 'same_rank') !== null)
          return step('peerRole:same_rank', x => setPeerRole(x, 'same_rank')!)
        return 'causal capsule seals no prober rank for this boundary'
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
    const t = transformOf(axis, cell[axis], base, seed)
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
