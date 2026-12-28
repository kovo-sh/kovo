/**
 * The operations of the run's surface no kernel round has judged an access-control claim on yet, as five raw reads of the
 * ledger's records: the routes a worker read in source, the ones two or more personas were answered `2xx` on, every other
 * one answered `2xx`, the ones answered by a redirect and never `2xx`, and the item `DELETE`s whose parent collection
 * answered `403`. An operation may sit in several. A verdict answers its own {@link ProofFamily} only, and only for the
 * persona its probe was sent as: a rejected header proof retires none of these rows, nor does a round as one persona
 * while another one served `2xx` there has had none. `partlyJudged` names what is still open on each judged operation.
 * Nothing is clipped or gated (Harness Law 3), and no path is guessed: a collection is the item's own template without its
 * last parameter, on the same origin, and a source route is listed under its mounted spelling only on a mount the app
 * itself named (`mountedSpellingsOf`).
 */
import { ROOT_FOOTER_SAMPLE_OPS } from '../../core/budgets/run-safety-budgets-swarm.ts'
import { answersByUniverse } from '../../core/coverage/run-surface-ledger.ts'
import type {
  ObservedMountFact,
  SurfaceAnswer,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { splitLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import { splitOperationSuffix } from '../../protocol/operation-key.ts'
import {
  routeSettlesNonAuthz,
  routesOfLabel,
  type ProveOracleDescriptor,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { assertNever } from './seam-contracts.ts'
import { isRedirect, mountedSpellingsOf, placeOf } from './mounted-source-spelling.ts'

/** What a proof asks of an operation, read off its route row's own declarations. */
export type ProofFamily =
  /** Who may reach it (tenancy, role, missing authentication, disclosure). */
  | 'access_control'
  /** What its input reaches: an interpreter, a file, a callback, a browser script. */
  | 'input_execution'
  /** What its response headers let through: a redirect, a CORS grant, a split header. */
  | 'header_redirect'
  /** What another site's page can do with it (CSRF, framing, socket hijack, sign-in leak). */
  | 'cross_site'
  /** Whether its state machine holds (races, tokens, session ends). */
  | 'protocol_state'

/** The families every operation is asked: `partlyJudged` lists a judged one until both have a verdict. */
const OPEN_ON_EVERY_OPERATION = ['access_control', 'input_execution'] as const

/** An operation some family's verdict of this run judged while another family, or another served persona, is still open. */
export interface PartlyJudgedRow extends UnprovedOperationRow {
  readonly judged: readonly ProofFamily[]
  readonly unproved: readonly (typeof OPEN_ON_EVERY_OPERATION)[number][]
  /** Who was answered `2xx` there and sent no access-control probe a kernel judged, first-seen order. */
  readonly unjudgedPersonas: readonly string[]
}

/** One unproved operation, spelled as its `route-coverage.json` `operations` row spells it. */
export interface UnprovedOperationRow {
  readonly op: string
  readonly origin: CanonicalOrigin
}

/** An unproved operation answered `2xx`. */
interface ServedRow extends UnprovedOperationRow {
  /** The authenticated, still unjudged personas served here that some other operation answered `403`. */
  readonly refusedElsewhere: readonly string[]
}

/** An unproved operation two or more personas were answered `2xx` on. */
export interface CrossPersonaRow extends ServedRow {
  readonly access: 'read' | 'write'
  /** Every persona answered `2xx` beside another in the same universe, first-seen order. */
  readonly personas: readonly string[]
}

/** An unproved operation answered `2xx`, though never to two personas in one state universe. */
export interface SinglePersonaRow extends ServedRow {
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
 * The five access-control lists, and `partlyJudged` (first-seen order). `crossPersona2xx`, `singlePersona2xx` and
 * `redirectOnly` read writes first, then reads served to a persona refused elsewhere, then object-ID reads, then
 * collection reads (`bySignal`), `singlePersona2xx` only after the rows whose answers already set personas side by side
 * (`isCrossPersonaSignal`). `sourceRoutes` and `deleteBesideCollection403` keep first-seen order.
 */
export interface UnprovedOperations {
  readonly sourceRoutes: readonly UnprovedOperationRow[]
  readonly crossPersona2xx: readonly CrossPersonaRow[]
  readonly singlePersona2xx: readonly SinglePersonaRow[]
  readonly redirectOnly: readonly RedirectOnlyRow[]
  readonly deleteBesideCollection403: readonly RefusedCollectionRow[]
  readonly partlyJudged: readonly PartlyJudgedRow[]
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

function proofFamilyOf(route: ProveOracleDescriptor): ProofFamily {
  const { effectPlane, settlement } = route.spec
  switch (effectPlane) {
    case 'state':
      return routeSettlesNonAuthz(route) ? 'protocol_state' : 'access_control'
    case 'cross_site_boundary':
      return 'cross_site'
    case 'sink_boundary':
      return settlement === 'header_contract' ? 'header_redirect' : 'input_execution'
    default:
      return assertNever(effectPlane, 'RouteEffectPlane')
  }
}

/**
 * Every claim of this run a kernel judged on the operation, whatever its verdict, as the family it answers and the persona
 * its probe was sent as. Another run's verdict never counts, nor does a round no kernel judged (unarmed host, transient
 * failure, missing prerequisite), and an oracle no route speaks for answers no family.
 */
const judgmentsOf = (o: SurfaceOperationRecord): { family: ProofFamily; persona: string }[] =>
  o.proofs
    .filter(p => p.phase !== 'prior_run' && p.verdict.kind !== 'host_unarmed')
    .flatMap(({ oracle, persona }) =>
      routesOfLabel(oracle).map(route => ({ family: proofFamilyOf(route), persona })),
    )

const is2xx = (status: number): boolean => status >= 200 && status < 300

/** What this run's verdicts answered on one operation. */
interface JudgedCoverage {
  /** First-seen order. */
  readonly families: readonly ProofFamily[]
  /** {@link PartlyJudgedRow.unjudgedPersonas}. */
  readonly unjudgedPersonas: readonly string[]
  /** An access-control verdict exists and every persona this run saw served has its own: the five lists drop the row. */
  readonly isAccessSettled: boolean
}

function judgedCoverageOf(o: SurfaceOperationRecord): JudgedCoverage {
  const judgments = judgmentsOf(o)
  const families = [...new Set(judgments.map(j => j.family))]
  const probed = new Set(
    judgments.filter(j => j.family === 'access_control').map(j => canonicalPersonaId(j.persona)),
  )
  const served = o.answers.filter(a => a.phase !== 'prior_run' && is2xx(a.status))
  const unjudgedPersonas = [...new Set(served.map(a => a.persona))].filter(
    p => !probed.has(canonicalPersonaId(p)),
  )
  return {
    families,
    unjudgedPersonas,
    isAccessSettled: probed.size > 0 && unjudgedPersonas.length === 0,
  }
}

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
 * The authenticated personas some operation answered `403` this session and never `2xx`: one that did both refused a state,
 * not the persona.
 */
function refusedPersonasOf(operations: readonly SurfaceOperationRecord[]): ReadonlySet<string> {
  const refused = new Set<string>()
  for (const o of operations) {
    const authenticated = o.answers.filter(a => a.authenticated)
    const served = servedPersonasOf(authenticated)
    for (const persona of personasAnswered(authenticated, status => status === 403))
      if (!served.includes(persona)) refused.add(persona)
  }
  return refused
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

/** A row to rank: only one answered `2xx` can name personas refused elsewhere. */
type RankedRow = UnprovedOperationRow | ServedRow

/**
 * `DELETE` / `PUT` / `PATCH` (0), other writes (1), reads served to a persona another operation refused (2), reads naming
 * an object id in their path (3), other reads (4).
 */
function signalRankOf(row: RankedRow): number {
  const { op } = row
  const { method, path } = splitLeadOperationKey(op)
  if (isStateChangingMethod(method)) return method === 'POST' ? 1 : 0
  if ('refusedElsewhere' in row && row.refusedElsewhere.length > 0) return 2
  const [template = ''] = splitOperationSuffix(path).path.split('?', 1)
  return template.split('/').includes(':id') ? 3 : 4
}

/** The rows by {@link signalRankOf}, equal ones in the order given. */
const bySignal = <Row extends RankedRow>(rows: readonly Row[]): Row[] =>
  [...rows].sort((a, b) => signalRankOf(a) - signalRankOf(b))

/** Every unproved operation answered `2xx`, by signal alone; between equals the cross-persona ones come first. */
export const servedBySignal = (
  u: Pick<UnprovedOperations, 'crossPersona2xx' | 'singlePersona2xx'>,
): (CrossPersonaRow | SinglePersonaRow)[] => bySignal([...u.crossPersona2xx, ...u.singlePersona2xx])

export function unprovedOperationsOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
): UnprovedOperations {
  const refusals = refusalsByPlace(operations)
  const refusedSomewhere = refusedPersonasOf(operations)
  const mountedSpellingOf = mountedSpellingsOf(operations, mounts)
  // Keyed by operation: a route the source spells both unmounted and mounted is one row.
  const sourceRoutes = new Map<string, UnprovedOperationRow>()
  const crossPersona2xx: CrossPersonaRow[] = []
  const signalled: SinglePersonaRow[] = []
  const oneSided: SinglePersonaRow[] = []
  const redirectOnly: RedirectOnlyRow[] = []
  const deleteBesideCollection403 = new Map<string, RefusedCollectionRow>()
  const partlyJudged: PartlyJudgedRow[] = []
  for (const o of operations) {
    const { origin, operation } = o.identity
    const row = { op: operation.key, origin }
    const { families: judged, unjudgedPersonas, isAccessSettled } = judgedCoverageOf(o)
    const unproved = OPEN_ON_EVERY_OPERATION.filter(family => !judged.includes(family))
    if (judged.length > 0 && (unproved.length > 0 || unjudgedPersonas.length > 0))
      partlyJudged.push({ ...row, judged, unproved, unjudgedPersonas })
    if (isAccessSettled) continue
    // Served here, so never refused here: any refusal is another operation's.
    const refusedElsewhere = servedPersonasOf(o.answers).filter(
      p => unjudgedPersonas.includes(p) && refusedSomewhere.has(p),
    )
    const mounted = mountedSpellingOf(o)
    const access = isStateChangingMethod(operation.method) ? 'write' : 'read'
    const cross = crossPersonasOf(o.answers)
    const served = servedPersonasOf(o.answers)
    const redirected = personasAnswered(o.answers, isRedirect)
    if (cross.length > 0) 
      crossPersona2xx.push({ ...row, access, personas: cross, refusedElsewhere })
    else if (served.length > 0) {
      const otherPersonas = personasAnswered(o.answers, () => true).filter(p => !served.includes(p))
      const rows = isCrossPersonaSignal(o.answers, served) ? signalled : oneSided
      rows.push({ ...row, access, personas: served, otherPersonas, refusedElsewhere })
    } else if (redirected.length > 0 && mounted === null)
      redirectOnly.push({ ...row, access, personas: redirected, locations: locationsOf(o.answers) })
    // What the source spelling stands for, unless that one is settled.
    if (mounted?.record && judgedCoverageOf(mounted.record).isAccessSettled) continue
    const { key, method, template } = mounted?.operation ?? operation
    const listed = { op: key, origin }
    if (o.sources.includes('source_attested')) sourceRoutes.set(placeOf(origin, key), listed)
    if (method !== 'DELETE' || !template.endsWith(ITEM_SUFFIX)) continue
    const collection = template.slice(0, -ITEM_SUFFIX.length) || '/'
    const refused = refusals.get(placeOf(origin, collection))
    if (refused !== undefined)
      deleteBesideCollection403.set(placeOf(origin, key), {
        ...listed,
        collection,
        refusedPersonas: [...refused],
      })
  }
  return {
    sourceRoutes: [...sourceRoutes.values()],
    crossPersona2xx: bySignal(crossPersona2xx),
    singlePersona2xx: [...bySignal(signalled), ...bySignal(oneSided)],
    redirectOnly: bySignal(redirectOnly),
    deleteBesideCollection403: [...deleteBesideCollection403.values()],
    partlyJudged,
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
