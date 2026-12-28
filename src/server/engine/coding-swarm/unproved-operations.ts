/**
 * The operations of the run's surface no kernel round has judged yet, as five raw reads of the ledger's records: the
 * routes a worker read in source, the ones two or more personas were answered `2xx` on, every other one answered `2xx`,
 * the ones answered by a redirect and never `2xx`, and the item `DELETE`s whose parent collection answered `403`. An
 * operation may sit in several. Nothing is clipped or gated (Harness Law 3), and no path is guessed: a collection is the
 * item's own template without its last parameter, on the same origin, and a source route is listed under its mounted
 * spelling only once the app itself redirected it there (`mountedRecordOf`).
 */
import { ROOT_FOOTER_SAMPLE_OPS } from '../../core/budgets/run-safety-budgets-swarm.ts'
import { answersByUniverse } from '../../core/coverage/run-surface-ledger.ts'
import type {
  SurfaceAnswer,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { surfaceOperationOf } from '../../core/url/lead-operation-key.ts'
import { isMountRedirect } from '../../core/url/mount-prefix.ts'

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

/** An unproved operation answered `2xx`, though never to two personas in one state universe. */
export interface SinglePersonaRow extends UnprovedOperationRow {
  readonly access: 'read' | 'write'
  /** Who was answered `2xx`, first-seen order (several only when no two share a known universe). */
  readonly personas: readonly string[]
  /** Every other persona answered there, none of them `2xx` (`[]`: nobody else tried it). */
  readonly otherPersonas: readonly string[]
}

/**
 * An unproved operation the wire answered by a redirect and nobody `2xx`: a Post/Redirect/Get write, or a read that only
 * points elsewhere. Whether that is a served action or a bounce to sign-in is the reader's judgment, off `locations`.
 */
export interface RedirectOnlyRow extends UnprovedOperationRow {
  readonly access: 'read' | 'write'
  /** Who was redirected, first-seen order. */
  readonly personas: readonly string[]
  /** The distinct routes those answers pointed at (`[]`: no `Location`). */
  readonly locations: readonly string[]
}

/**
 * An unproved item `DELETE` and the personas its parent collection answered `403`. Only a kernel verdict on `op` removes
 * the row; it names no owner, for the host assigns it to nobody (a claim lives on a board lead).
 */
export interface RefusedCollectionRow extends UnprovedOperationRow {
  readonly collection: string
  readonly refusedPersonas: readonly string[]
}

/**
 * The five lists, each in first-seen operation order; `singlePersona2xx` lists the ones whose answers already set
 * personas side by side first (`isCrossPersonaSignal`) and `redirectOnly` the writes.
 */
export interface UnprovedOperations {
  readonly sourceRoutes: readonly UnprovedOperationRow[]
  readonly crossPersona2xx: readonly CrossPersonaRow[]
  readonly singlePersona2xx: readonly SinglePersonaRow[]
  readonly redirectOnly: readonly RedirectOnlyRow[]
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

const is2xx = (status: number): boolean => status >= 200 && status < 300

/** A `3xx` that sends the client elsewhere (`304` revalidates a cached answer instead). */
const isRedirect = (status: number): boolean => status >= 300 && status < 400 && status !== 304

/** Whether a client follows this redirect with the method it sent (RFC 9110 §15.4: a write keeps it on `307` / `308`). */
const keepsMethod = (status: number, method: string): boolean =>
  isRedirect(status) && (!isStateChangingMethod(method) || status === 307 || status === 308)

/** An answer the live target itself gave this session (never a lab fork's, nor one of an unknown universe). */
const isLiveTarget = (a: SurfaceAnswer): boolean =>
  a.phase === 'live' && a.universe.kind === 'canonical'

/** The personas this session saw answered `2xx`, whatever state drew each answer, first-seen order. */
export const servedPersonasOf = (answers: readonly SurfaceAnswer[]): string[] =>
  personasAnswered(answers, is2xx)

/**
 * Whether an operation's answers, whatever state drew each, set personas side by side: several answered `2xx`, or an
 * authenticated one never served answered `403` beside them (an anonymous refusal tells no two accounts apart). It
 * orders open work only: answers of two states are no evidence about each other (`crossPersonasOf`).
 */
const isCrossPersonaSignal = (
  answers: readonly SurfaceAnswer[],
  served: readonly string[],
): boolean =>
  served.length > 1 ||
  personasAnswered(
    answers.filter(a => a.authenticated),
    status => status === 403,
  ).some(p => !served.includes(p))

/** The personas answered `2xx` in a universe that so answered two or more: a fork's answer never pairs with a live one. */
const crossPersonasOf = (answers: readonly SurfaceAnswer[]): string[] => [
  ...new Set(
    [...answersByUniverse(answers).values()]
      .map(drawn => personasAnswered(drawn, is2xx))
      .filter(personas => personas.length >= 2)
      .flat(),
  ),
]

/** A path template or operation key on its origin. */
const placeOf = (origin: CanonicalOrigin, spelling: string): string => `${origin} ${spelling}`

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

/**
 * The mounted operation the app redirects every request of `o` to (`/admin/users` -> `/en/admin/users`), once the live
 * target answered there with anything but `404`. `null` for a spelling nobody sent, one answered any other way even
 * once, and one whose redirect does more than add a mount: each stays its own row.
 */
function mountedRecordOf(
  o: SurfaceOperationRecord,
  byKey: ReadonlyMap<string, SurfaceOperationRecord>,
): SurfaceOperationRecord | null {
  const { origin, operation } = o.identity
  const { method, template, dispatch, opId } = operation
  if (dispatch !== '' || opId !== '' || !o.answers.some(isLiveTarget)) return null
  const [target, ...others] = new Set(
    o.answers.map(a => (keepsMethod(a.status, method) ? a.locationTemplate : null)),
  )
  if (target === undefined || target === null || others.length > 0) return null
  if (!target.startsWith('/')) return null // another origin
  const to = surfaceOperationOf(method, target, 'template')
  if (to === null || !isMountRedirect(template, to.template)) return null
  const mounted = byKey.get(placeOf(origin, to.key))
  return mounted?.answers.some(a => isLiveTarget(a) && a.status !== 404) ? mounted : null
}

/** Whether a persona beyond the ones answered `2xx` was answered on the operation. */
export const isTriedByOthers = (r: SinglePersonaRow): boolean =>
  r.personas.length + r.otherPersonas.length > 1

/** The distinct routes this session's redirects pointed at, first-seen order. */
const locationsOf = (answers: readonly SurfaceAnswer[]): string[] => [
  ...new Set(
    answers
      .filter(a => a.phase === 'live' && isRedirect(a.status))
      .flatMap(a => a.locationTemplate ?? []),
  ),
]

export function unprovedOperationsOf(
  operations: readonly SurfaceOperationRecord[],
): UnprovedOperations {
  const refusals = refusalsByPlace(operations)
  const byKey = new Map(
    operations.map(o => [placeOf(o.identity.origin, o.identity.operation.key), o]),
  )
  // Keyed by operation: a route the source spells both unmounted and mounted is one row.
  const sourceRoutes = new Map<string, UnprovedOperationRow>()
  const crossPersona2xx: CrossPersonaRow[] = []
  const signalled: SinglePersonaRow[] = []
  const oneSided: SinglePersonaRow[] = []
  const redirectOnly: RedirectOnlyRow[] = []
  const deleteBesideCollection403: RefusedCollectionRow[] = []
  for (const o of operations) {
    if (kernelJudged(o)) continue
    const { origin, operation } = o.identity
    const { method, template } = operation
    const row = { op: operation.key, origin }
    const mounted = mountedRecordOf(o, byKey)
    const listed = mounted ?? o
    if (o.sources.includes('source_attested') && !kernelJudged(listed)) {
      const { key } = listed.identity.operation
      sourceRoutes.set(placeOf(origin, key), { op: key, origin })
    }
    const access = isStateChangingMethod(method) ? 'write' : 'read'
    const cross = crossPersonasOf(o.answers)
    const served = servedPersonasOf(o.answers)
    const redirected = personasAnswered(o.answers, isRedirect)
    if (cross.length > 0) crossPersona2xx.push({ ...row, access, personas: cross })
    else if (served.length > 0) {
      const otherPersonas = personasAnswered(o.answers, () => true).filter(p => !served.includes(p))
      const rows = isCrossPersonaSignal(o.answers, served) ? signalled : oneSided
      rows.push({ ...row, access, personas: served, otherPersonas })
    } else if (redirected.length > 0 && mounted === null)
      redirectOnly.push({ ...row, access, personas: redirected, locations: locationsOf(o.answers) })
    if (method !== 'DELETE' || !template.endsWith(ITEM_SUFFIX)) continue
    const collection = template.slice(0, -ITEM_SUFFIX.length) || '/'
    const refused = refusals.get(placeOf(origin, collection))
    if (refused !== undefined)
      deleteBesideCollection403.push({
        ...row,
        collection,
        refusedPersonas: [...refused],
      })
  }
  // Stable: first-seen order among the writes and among the reads.
  redirectOnly.sort((a, b) => Number(a.access === 'read') - Number(b.access === 'read'))
  return {
    sourceRoutes: [...sourceRoutes.values()],
    crossPersona2xx,
    singlePersona2xx: [...signalled, ...oneSided],
    redirectOnly,
    deleteBesideCollection403,
  }
}

/**
 * Each row's operation. The origin follows it (` @<origin>`) only when the rows span several, for then the operation
 * alone does not name the row.
 */
function opNamesOf(rows: readonly UnprovedOperationRow[]): string[] {
  const isMultiOrigin = new Set(rows.map(r => r.origin)).size > 1
  return rows.map(r => (isMultiOrigin ? `${r.op} @${r.origin}` : r.op))
}

/** `[POST /a; PUT /b/:id; +N more]`: the first `ROOT_FOOTER_SAMPLE_OPS` rows and how many the sample leaves out. */
export function renderOpSample(rows: readonly UnprovedOperationRow[]): string {
  const shown = opNamesOf(rows).slice(0, ROOT_FOOTER_SAMPLE_OPS)
  const rest = rows.length - shown.length
  return `[${[...shown, ...(rest > 0 ? [`+${rest} more`] : [])].join('; ')}]`
}

/** `N [DELETE /a/:id; DELETE /b/:id]`, every row named; `''` when there is none. */
export function renderRefusedCollectionRows(rows: readonly RefusedCollectionRow[]): string {
  if (rows.length === 0) return ''
  return `${rows.length} [${opNamesOf(rows).join('; ')}]`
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
