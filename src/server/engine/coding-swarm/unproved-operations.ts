/**
 * The operations of the run's surface no kernel round has judged yet, as three raw reads of the ledger's records: the
 * routes a worker read in source, the ones two or more personas were answered `2xx` on, and the item `DELETE`s whose
 * parent collection answered `403`. An operation may sit in several. Nothing is ranked, clipped or gated (Harness Law
 * 3), and no path is guessed: a collection is the item's own template without its last parameter, on the same origin.
 */
import { answersByUniverse } from '../../core/coverage/run-surface-ledger.ts'
import type {
  ObservedMountFact,
  SurfaceAnswer,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  expandMountPrefixAncestors,
  inferObservedLiveMountPrefixes,
  type MountPrefixEvidence,
} from '../../core/url/mount-prefix.ts'
import { assertNever } from './seam-contracts.ts'

/** One unproved operation, spelled as its `route-coverage.json` `operations` row spells it. */
export interface UnprovedOperationRow {
  readonly op: string
  readonly origin: CanonicalOrigin
}

/** An unproved operation two or more personas were answered `2xx` on. */
export interface CrossPersonaRow extends UnprovedOperationRow {
  readonly access: 'read' | 'write'
  /** Every persona answered `2xx` beside another in the same universe, first-seen order. */
  readonly personas: readonly string[]
}

/** An unproved item `DELETE` and the personas its parent collection answered `403`. */
export interface RefusedCollectionRow extends UnprovedOperationRow {
  readonly collection: string
  readonly refusedPersonas: readonly string[]
  /** An assigned formal prove, open for as long as the row is listed: only a kernel verdict on `op` removes it. */
  readonly formalProve: 'open_assigned'
}

/** The three lists, each in first-seen operation order. */
export interface UnprovedOperations {
  readonly sourceRoutes: readonly UnprovedOperationRow[]
  readonly crossPersona2xx: readonly CrossPersonaRow[]
  readonly deleteBesideCollection403: readonly RefusedCollectionRow[]
}

/** The counts of {@link UnprovedOperations} and the rows they count (the footer's `unproved_*` segments). */
export interface UnprovedTally {
  readonly sourceRoutes: number
  readonly crossPersonaReads: number
  readonly crossPersonaWrites: number
  readonly deleteBesideCollection403: number
  readonly rows: UnprovedOperations
}

/** The last segment of an item's canonical template (every parameter reads `:id`). */
const ITEM_SUFFIX = '/:id'

/** Distinct personas this session saw answered with a status `is` admits. */
const personasAnswered = (
  answers: readonly SurfaceAnswer[],
  is: (status: number) => boolean,
): string[] => [
  ...new Set(answers.filter(a => a.phase === 'live' && is(a.status)).map(a => a.persona)),
]

/**
 * Whether a kernel judged a claim of this run on the operation, whatever its verdict. Another run's verdict never counts,
 * nor does a round no kernel judged (unarmed host, transient failure, missing prerequisite).
 */
const kernelJudged = (o: SurfaceOperationRecord): boolean =>
  o.proofs.some(p => p.phase !== 'prior_run' && p.verdict.kind !== 'host_unarmed')

/** The personas answered `2xx` in a universe that so answered two or more: a fork's answer never pairs with a live one. */
const crossPersonasOf = (answers: readonly SurfaceAnswer[]): string[] => [
  ...new Set(
    [...answersByUniverse(answers).values()]
      .map(drawn => personasAnswered(drawn, status => status >= 200 && status < 300))
      .filter(personas => personas.length >= 2)
      .flat(),
  ),
]

const placeOf = (origin: CanonicalOrigin, template: string): string => `${origin} ${template}`

/** Personas answered `403` per origin and path template, any method. */
function refusalsByPlace(operations: readonly SurfaceOperationRecord[]): Map<string, Set<string>> {
  const refusals = new Map<string, Set<string>>()
  for (const { identity, answers } of operations) {
    const refused = personasAnswered(answers, status => status === 403)
    if (refused.length === 0) continue
    const place = placeOf(identity.origin, identity.operation.template)
    refusals.set(place, new Set([...(refusals.get(place) ?? []), ...refused]))
  }
  return refusals
}

const is2xx = (a: SurfaceAnswer): boolean => a.status >= 200 && a.status < 300

/** The mount prefixes one origin's live `2xx` paths and recorded mount sightings show, with their ancestors. */
function mountPrefixesOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
): string[] {
  const evidence: MountPrefixEvidence[] = operations.map(o => ({
    kind: 'live_shape',
    path: o.identity.operation.template,
  }))
  const served: string[] = []
  for (const { kind, path } of mounts)
    switch (kind) {
      case 'served_spec':
        served.push(path)
        break
      case 'root_redirect':
      case 'auth_path':
        evidence.push({ kind, path })
        break
      default:
        assertNever(kind, 'ObservedMountKind')
    }
  return expandMountPrefixAncestors([...served, ...inferObservedLiveMountPrefixes(evidence)])
}

/** The first path segment of an operation on its origin: the subtree its spelling claims. */
const subtreeOf = ({ identity: { origin, operation } }: SurfaceOperationRecord): string =>
  placeOf(origin, operation.template.split('/')[1] ?? '')

/** One operation's slot with its template under `prefix` (dispatch query and protocol op kept). */
const slotOf = ({ identity }: SurfaceOperationRecord, prefix: string): string => {
  const { method, template, dispatch, opId } = identity.operation
  return JSON.stringify([identity.origin, method, `${prefix}${template}`, dispatch, opId])
}

/**
 * `operations` with each stale unmounted source spelling (`/orders`) joined to the one operation that answered `2xx`
 * under an observed mount prefix (`/ctx/orders`), which takes over its `source_attested` mark. A spelling stays its own
 * row when anything but the source reading named it, a prove ran on it, its top-level subtree answered anything but
 * `404`, two mounted operations fit it, or the source names the mounted path too (two routes, not one).
 */
export function joinMountedSourceRoutes(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
): readonly SurfaceOperationRecord[] {
  const live = operations.filter(o => o.answers.some(a => a.phase === 'live' && is2xx(a)))
  const liveBySlot = new Map(live.map(o => [slotOf(o, ''), o]))
  const prefixes = new Map(
    [...new Set(live.map(o => o.identity.origin))].map(origin => [
      origin,
      mountPrefixesOf(
        live.filter(o => o.identity.origin === origin),
        mounts.filter(m => m.origin === origin),
      ),
    ]),
  )
  const answeredSubtrees = new Set(
    operations.filter(o => o.answers.some(a => a.status !== 404)).map(subtreeOf),
  )
  const stale = new Set<SurfaceOperationRecord>()
  const attested = new Set<SurfaceOperationRecord>()
  for (const o of operations) {
    if (o.sources.length === 0 || o.sources.some(s => s !== 'source_attested')) continue
    if (o.proofs.length > 0 || answeredSubtrees.has(subtreeOf(o))) continue
    const mounted = (prefixes.get(o.identity.origin) ?? []).flatMap(
      prefix => liveBySlot.get(slotOf(o, prefix)) ?? [],
    )
    const [only] = mounted
    if (only === undefined || mounted.length > 1 || only.sources.includes('source_attested'))
      continue
    stale.add(o)
    attested.add(only)
  }
  if (stale.size === 0) return operations
  return operations
    .filter(o => !stale.has(o))
    .map(o => (attested.has(o) ? { ...o, sources: [...o.sources, 'source_attested'] } : o))
}

export function unprovedOperationsOf(
  operations: readonly SurfaceOperationRecord[],
): UnprovedOperations {
  const refusals = refusalsByPlace(operations)
  const sourceRoutes: UnprovedOperationRow[] = []
  const crossPersona2xx: CrossPersonaRow[] = []
  const deleteBesideCollection403: RefusedCollectionRow[] = []
  for (const o of operations) {
    if (kernelJudged(o)) continue
    const { origin, operation } = o.identity
    const { method, template } = operation
    const row = { op: operation.key, origin }
    if (o.sources.includes('source_attested')) sourceRoutes.push(row)
    const personas = crossPersonasOf(o.answers)
    if (personas.length > 0)
      crossPersona2xx.push({
        ...row,
        access: isStateChangingMethod(method) ? 'write' : 'read',
        personas,
      })
    if (method !== 'DELETE' || !template.endsWith(ITEM_SUFFIX)) continue
    const collection = template.slice(0, -ITEM_SUFFIX.length) || '/'
    const refused = refusals.get(placeOf(origin, collection))
    if (refused !== undefined)
      deleteBesideCollection403.push({
        ...row,
        collection,
        refusedPersonas: [...refused],
        formalProve: 'open_assigned',
      })
  }
  return { sourceRoutes, crossPersona2xx, deleteBesideCollection403 }
}

export function unprovedTallyOf(u: UnprovedOperations): UnprovedTally {
  const writes = u.crossPersona2xx.filter(r => r.access === 'write').length
  return {
    sourceRoutes: u.sourceRoutes.length,
    crossPersonaReads: u.crossPersona2xx.length - writes,
    crossPersonaWrites: writes,
    deleteBesideCollection403: u.deleteBesideCollection403.length,
    rows: u,
  }
}
