/**
 * The operations of the run's surface no kernel round has judged yet, as four raw reads of the ledger's records: the
 * routes a worker read in source, the ones two or more personas were answered `2xx` on, every other one answered `2xx`,
 * and the item `DELETE`s whose parent collection answered `403`. An operation may sit in several. Nothing is clipped or
 * gated (Harness Law 3), and no path is guessed: a collection is the item's own template without its last parameter, on
 * the same origin.
 */
import { ROOT_FOOTER_SAMPLE_OPS } from '../../core/budgets/run-safety-budgets-swarm.ts'
import { answersByUniverse } from '../../core/coverage/run-surface-ledger.ts'
import type {
  SurfaceAnswer,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'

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
 * An unproved item `DELETE` and the personas its parent collection answered `403`. Only a kernel verdict on `op` removes
 * the row; it names no owner, for the host assigns it to nobody (a claim lives on a board lead).
 */
export interface RefusedCollectionRow extends UnprovedOperationRow {
  readonly collection: string
  readonly refusedPersonas: readonly string[]
}

/** The four lists, each in first-seen operation order; `singlePersona2xx` lists the ones nobody else tried first. */
export interface UnprovedOperations {
  readonly sourceRoutes: readonly UnprovedOperationRow[]
  readonly crossPersona2xx: readonly CrossPersonaRow[]
  readonly singlePersona2xx: readonly SinglePersonaRow[]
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

/** The personas answered `2xx` in a universe that so answered two or more: a fork's answer never pairs with a live one. */
const crossPersonasOf = (answers: readonly SurfaceAnswer[]): string[] => [
  ...new Set(
    [...answersByUniverse(answers).values()]
      .map(drawn => personasAnswered(drawn, is2xx))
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

/** Whether a persona beyond the ones answered `2xx` was answered on the operation. */
export const isTriedByOthers = (r: SinglePersonaRow): boolean =>
  r.personas.length + r.otherPersonas.length > 1

export function unprovedOperationsOf(
  operations: readonly SurfaceOperationRecord[],
): UnprovedOperations {
  const refusals = refusalsByPlace(operations)
  const sourceRoutes: UnprovedOperationRow[] = []
  const crossPersona2xx: CrossPersonaRow[] = []
  const singlePersona2xx: SinglePersonaRow[] = []
  const deleteBesideCollection403: RefusedCollectionRow[] = []
  for (const o of operations) {
    if (kernelJudged(o)) continue
    const { origin, operation } = o.identity
    const { method, template } = operation
    const row = { op: operation.key, origin }
    if (o.sources.includes('source_attested')) sourceRoutes.push(row)
    const access = isStateChangingMethod(method) ? 'write' : 'read'
    const cross = crossPersonasOf(o.answers)
    const served = personasAnswered(o.answers, is2xx)
    if (cross.length > 0) crossPersona2xx.push({ ...row, access, personas: cross })
    else if (served.length > 0) {
      const otherPersonas = personasAnswered(o.answers, () => true).filter(p => !served.includes(p))
      singlePersona2xx.push({ ...row, access, personas: served, otherPersonas })
    }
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
  // Stable: first-seen order within each half.
  singlePersona2xx.sort((a, b) => Number(isTriedByOthers(a)) - Number(isTriedByOthers(b)))
  return { sourceRoutes, crossPersona2xx, singlePersona2xx, deleteBesideCollection403 }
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
