/**
 * The operations of the run's surface no kernel round has settled an access-control claim on yet, as five raw reads of the
 * ledger's records: the routes a worker read in source, the ones two or more personas were answered `2xx` on, every other
 * one answered `2xx`, the ones answered by a redirect and never `2xx`, and the item `DELETE`s whose parent collection
 * answered `403`. An operation may sit in several. Only a confirmation, a refutation or, for access control, an effect
 * sealed for the policy review settles (`isSettling`), and only what its {@link SettledClaim} covers: a rejected header proof retires none of these
 * rows, nor does a round as one persona while another one served `2xx` there has had none. `partlyJudged` names what is still open on each judged operation.
 * Nothing is clipped or gated (Harness Law 3), and no path is guessed: a collection is the item's own template without its
 * last parameter, on the same origin, and a source route is listed under its mounted spellings, one row each, only on
 * mounts the app named or its handler file's own routes show (`mountedSpellingsOf`).
 * An operation is `(method, path template, wireObservedServedIdParams)`: requests that sent served object ids in different
 * query or body parameters reach different objects, so each distinct set of them is a row of its own, settled by its own rounds.
 */
import { answersByUniverse } from '../../core/coverage/run-surface-ledger.ts'
import type {
  ObservedMountFact,
  SurfaceAnswer,
  SurfaceOperationRecord,
  SurfaceProof,
  ProbedInput,
} from '../../core/coverage/surface-ledger-types.ts'
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { splitLeadOperationKey, type SurfaceOperation } from '../../core/url/lead-operation-key.ts'
import type { ProofFamily } from '../../verify/coding-prove/oracle-spec-row-helpers.ts'
import { proofFamiliesOf } from '../../verify/coding-prove/prove-oracle-routing.ts'
import { refutedReadingOf } from '../../verify/leads/reject-lattice.ts'
import {
  type InputsLeft,
  inputsLeftOf,
  type ParamCoverage,
  type ParamFrontier,
  type ProvedParam,
  type UnsentParams,
} from './param-frontier.ts'
import type { DeclaredParam, ParamName } from '../../protocol/param-name.ts'
import { assertNever } from './seam-contracts.ts'
import { withServedIdParams } from './served-id-params.ts'
import {
  isRedirect,
  mountedSpellingsOf,
  placeOf,
  standsAsSpelled,
} from './mounted-source-spelling.ts'

/** The families every operation is asked: it stays open until each is settled. */
const OPEN_ON_EVERY_OPERATION = ['authz', 'input_execution', 'header_contract'] as const
export type AskedProofFamily = (typeof OPEN_ON_EVERY_OPERATION)[number]

/**
 * What one settling verdict answers on its operation:
 * - `operation`: its family's question, for every request there.
 * - `input`: the inputs its round tested (`probed`). The family closes only where the app declares its parameters, once every
 *   declared or observed input was tested; a verdict that names none stands for the last one left, unless the app declares
 *   that one ({@link closesInputs}).
 * - `object`: who may reach the served object, for the persona the probe was sent as.
 */
export type SettledClaim =
  | {
      readonly scope: 'operation'
      readonly family: Exclude<ProofFamily, 'authz' | 'input_execution'>
    }
  | { readonly scope: 'input'; readonly family: 'input_execution'; readonly probed: ProbedInput }
  | { readonly scope: 'object'; readonly family: 'authz'; readonly persona: string }

/**
 * How far this run's personas got on an operation, strongest first: `2xx` to two or more in one state universe, `2xx` but
 * never to two in one universe, no `2xx` but a redirect that `isTellingRedirect` keeps (a signed-in persona's, or a
 * signed-out one's that hands something over), or neither (refused, failed, never sent, or only bounced signed out).
 */
type PersonaCoverage = 'cross_persona_2xx' | 'single_persona_2xx' | 'redirect_only' | 'unserved'

/** An operation this run settled some family of while another family, or another served persona, is still open. */
export interface PartlyJudgedRow extends UnprovedOperationRow {
  /** `input_execution` is in `unproved` too while another input there is owed. */
  readonly judged: readonly ProofFamily[]
  readonly unproved: readonly AskedProofFamily[]
  /** Who was answered `2xx` there and sent no access-control probe that settled, first-seen order. */
  readonly unjudgedPersonas: readonly string[]
}

/** One unproved operation, spelled as its `route-coverage.json` `operations` row spells it. */
export interface UnprovedOperationRow {
  readonly op: string
  readonly origin: CanonicalOrigin
  /** The query or body parameters its requests sent a served object id in, sorted (`[]`: none); part of the row's identity. */
  readonly wireObservedServedIdParams: readonly string[]
}

/** Who sent a round's probe or an explored request, and one persona the host recorded as owner of its object. */
export interface ProberOwnerPair {
  readonly prober: string
  readonly attestedOwner: string
}

/** A persona answered `2xx`, and whose object the host attests that answer held. */
export interface ServedOwner {
  readonly prober: string
  readonly owner:
    | { readonly kind: 'attested'; readonly persona: string }
    /** No answer it drew showed another persona's canary: its own object, a shared one or an unmarked one. */
    | { readonly kind: 'unattested' }
}

/**
 * One operation with a proof family still open: answered (`isAdmitted`), or named by source or a spec whether or not a
 * request reached it. Raw facts only: no rank, no severity, no next step.
 */
export interface OpenOperationRow {
  readonly method: string
  /** `/template[?declared-branch][#protocol-op]`, spelled as the app serves it. */
  readonly pathTemplate: string
  readonly origin: CanonicalOrigin
  /** {@link UnprovedOperationRow.wireObservedServedIdParams}: the third part of the row's identity. */
  readonly wireObservedServedIdParams: readonly string[]
  /** Every persona this run saw answered there and each distinct status it drew (`{}`: no request reached it). */
  readonly answeringPersonas: Readonly<Record<string, readonly number[]>>
  /**
   * Read off the same answers, universes kept apart: `answeringPersonas` alone does not tell them apart, so two personas
   * served there may order the work (`wireStateOf`) but never count as one state's coverage.
   */
  readonly personaCoverage: PersonaCoverage
  /** The distinct routes its redirects pointed at, whoever drew them (`[]`: none, or no `Location`). */
  readonly redirectLocations: readonly string[]
  /** Settled prove rounds of this run on it, whatever each verdict. */
  readonly proveAttempts: number
  /**
   * Each distinct prober and host-attested object owner of those rounds, then of the explored answers, first-seen order
   * (`[]`: no owner attested).
   */
  readonly proberOwnerPairs: readonly ProberOwnerPair[]
  /** What each persona answered `2xx` there, with no settled access-control probe of its own, was served. */
  readonly servedOwners: readonly ServedOwner[]
  /** Asked families not settled there; `authz` stays while a persona served `2xx` has no settlement of its own. */
  readonly outstandingProofFamilies: readonly AskedProofFamily[]
  /** Those of them no prove round ended in a verdict on, for any persona (a round the host never armed is none). */
  readonly untriedProofFamilies: readonly AskedProofFamily[]
  /** Parameters the app declares there that no served request of any persona sent, nor a verdict tested. */
  readonly unsentParams: UnsentParams
  /** Declared parameters a served request sent and no `input_execution` verdict of this row tested. */
  readonly exploredOnlyParams: readonly DeclaredParam[]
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
 * An unproved operation nobody was answered `2xx` on and the wire answered by a telling redirect ({@link PersonaCoverage}):
 * a Post/Redirect/Get write, a read that only points elsewhere, or a signed-out hand-off of a value or
 * to another origin. Whether that is a served action or a bounce to sign-in is the reader's judgment, off `locations`.
 */
export interface RedirectOnlyRow extends UnprovedOperationRow {
  readonly access: 'read' | 'write'
  /** Who was redirected, first-seen order. */
  readonly personas: readonly string[]
  /** The distinct routes those answers pointed at (`[]`: no `Location`). */
  readonly locations: readonly string[]
}

/**
 * An unproved item `DELETE` and the personas its parent collection answered `403`. Only a settled access claim on `op`
 * removes the row; it names no owner, for the host assigns it to nobody (a claim lives on a board lead).
 */
export interface RefusedCollectionRow extends UnprovedOperationRow {
  readonly collection: string
  readonly refusedPersonas: readonly string[]
}

/**
 * The five access-control lists, `partlyJudged` and `open`, each in first-seen order; `singlePersona2xx` first lists the
 * rows whose answers already set personas side by side (`isCrossPersonaSignal`).
 */
export interface UnprovedOperations {
  readonly sourceRoutes: readonly UnprovedOperationRow[]
  readonly crossPersona2xx: readonly CrossPersonaRow[]
  readonly singlePersona2xx: readonly SinglePersonaRow[]
  readonly redirectOnly: readonly RedirectOnlyRow[]
  readonly deleteBesideCollection403: readonly RefusedCollectionRow[]
  readonly partlyJudged: readonly PartlyJudgedRow[]
  /** Every operation with a proof family still open: the one list the open-work counts and `board-frontier.ts` read. */
  readonly open: readonly OpenOperationRow[]
}

/** The counts of {@link UnprovedOperations} and the rows they count (the footer's `unproved_*` segments). */
export interface UnprovedTally {
  readonly sourceRoutes: number
  readonly deleteBesideCollection403: number
  readonly rows: UnprovedOperations
}

/** The last segment of an item's canonical template (every parameter reads `:id`). */
const ITEM_SUFFIX = '/:id'

/** Distinct personas `answers` shows answered with a status `is` admits, whatever phase saw it. */
const personasDrawing = (
  answers: readonly SurfaceAnswer[],
  is: (status: number) => boolean,
): string[] => [...new Set(answers.filter(a => is(a.status)).map(a => a.persona))]

const liveAnswersOf = (answers: readonly SurfaceAnswer[]): SurfaceAnswer[] =>
  answers.filter(a => a.phase === 'live')

/** Distinct personas this session saw answered with a status `is` admits. */
const personasAnswered = (
  answers: readonly SurfaceAnswer[],
  is: (status: number) => boolean,
): string[] => personasDrawing(liveAnswersOf(answers), is)

function settledClaimOf(
  family: ProofFamily,
  { persona, probedInput = { kind: 'unattributed' } }: SurfaceProof,
): SettledClaim {
  if (family === 'authz') return { scope: 'object', family, persona }
  if (family === 'input_execution') return { scope: 'input', family, probed: probedInput }
  return { scope: 'operation', family }
}

/**
 * Whether a verdict settles its claim in `family`: the kernel confirmed it, or its reject code is a refutation in the
 * shared reject lattice. The code decides, never the ledger outcome (most refutations are recorded `open`). A
 * `policy_sealed` round settles access control alone: the policy review decides its sealed effect, so no further prove is
 * owed there. An open policy without that seal, a defect of the attempt or its script, an unarmed host and a missing or
 * unregistered code leave the claim owed, and so does a canary absence: the ledger holds no fact that the probe selected the owner's object. An uninvoked browser
 * binding settles only beside the host fact that its page rendered without the nonce.
 */
function isSettling(
  { verdict, reasonCode, nonceReflection }: SurfaceProof,
  family: ProofFamily,
): boolean {
  switch (verdict.kind) {
    case 'confirmed':
      return true
    case 'policy_sealed':
      return family === 'authz'
    case 'host_unarmed':
      return false
    case 'kernel_judged':
      return (
        reasonCode !== null &&
        refutedReadingOf(reasonCode, 'unattested', nonceReflection) !== 'attempt_defect'
      )
    default:
      return assertNever(verdict, 'ProofSettlementState')
  }
}

export const is2xx = (status: number): boolean => status >= 200 && status < 300

/** What this run drew and judged on one operation with one set of served-id parameters. */
interface ServedIdVariant extends Pick<UnprovedOperationRow, 'wireObservedServedIdParams'> {
  readonly answers: readonly SurfaceAnswer[]
  readonly proofs: readonly SurfaceProof[]
  readonly settled: SettledCoverage
}

/**
 * This run's facts on an operation (`null`: nothing named or sent it), split by the served-id parameters of the request
 * behind each, first-seen order. One with no fact of this run is a single variant without parameters.
 */
function servedIdVariantsOf(
  o: SurfaceOperationRecord | null,
  arityOf: (elsewhere: readonly string[], tested: readonly ParamName[]) => InputArity,
): ServedIdVariant[] {
  const answers = (o?.answers ?? []).filter(a => a.phase !== 'prior_run')
  const proofs = (o?.proofs ?? []).filter(p => p.phase !== 'prior_run')
  const keyOf = (fact: SurfaceAnswer | SurfaceProof): string =>
    JSON.stringify(fact.wireObservedServedIdParams)
  const sets = new Map([...answers, ...proofs].map(f => [keyOf(f), f.wireObservedServedIdParams]))
  if (sets.size === 0) sets.set('[]', [])
  return [...sets].map(([key, wireObservedServedIdParams]) => {
    const own = {
      answers: answers.filter(a => keyOf(a) === key),
      proofs: proofs.filter(p => keyOf(p) === key),
    }
    const elsewhere = [...sets.values()]
      .flat()
      .filter(name => !wireObservedServedIdParams.includes(name))
    return {
      wireObservedServedIdParams,
      ...own,
      settled: settledCoverageOf(own, tested => arityOf(elsewhere, tested)),
    }
  })
}

/**
 * The parameters this run's `input_execution` verdicts tested on `o` whichever served-id parameters its requests carried: one
 * tested beside some of those sets alone is still owed beside another.
 */
export function testedInputsOf(o: SurfaceOperationRecord): readonly ParamName[] {
  const [first = [], ...rest] = servedIdVariantsOf(o, () => ({ kind: 'open_or_schemaless' })).map(
    v => v.settled.provedParams.filter(p => p.family === 'input_execution').map(p => p.param),
  )
  return first.filter(({ plane, name }) =>
    rest.every(tested => tested.some(p => p.plane === plane && p.name === name)),
  )
}

const isAuthzOpen = ({ settled }: ServedIdVariant): boolean => settled.outstanding.includes('authz')

/** What this run's verdicts settled on one operation. */
interface SettledCoverage {
  /** First-seen order. */
  readonly families: readonly ProofFamily[]
  /** {@link PartlyJudgedRow.unproved}. */
  readonly unproved: readonly AskedProofFamily[]
  /** {@link PartlyJudgedRow.unjudgedPersonas}. */
  readonly unjudgedPersonas: readonly string[]
  /** {@link OpenOperationRow.outstandingProofFamilies}: the five lists hold the row while `authz` is among them. */
  readonly outstanding: readonly AskedProofFamily[]
  /** {@link OpenOperationRow.untriedProofFamilies}. */
  readonly untried: readonly AskedProofFamily[]
  /** Each parameter a settling verdict tested, once per family that verdict answers. */
  readonly provedParams: readonly ProvedParam[]
}

/** `left` and the ids of the path: each is an input no verdict names, as no parameter does. */
const withPathInputs = (left: InputsLeft, template: string): InputsLeft =>
  left.kind === 'unread' ? left : { ...left, observed: left.observed + idCountOf(template) }

/**
 * What the run knows of an operation's inputs. `closed_schema`: a spec, schema, form or source reading declares parameters
 * there, and `left` counts the inputs no verdict tested. `open_or_schemaless`: nothing declares any, so the fields requests
 * happened to send are no bound on the ones its handler reads.
 */
type InputArity =
  | { readonly kind: 'closed_schema'; readonly left: InputsLeft }
  | { readonly kind: 'open_or_schemaless' }

/** The arity `records` (every spelling of the operation at `template`) attest. */
function inputArityOf(
  records: readonly SurfaceOperationRecord[],
  template: string,
  elsewhere: readonly string[],
  tested: readonly ParamName[],
): InputArity {
  if (!records.some(o => o.paramSlots.length > 0 || o.declaredParams.length > 0))
    return { kind: 'open_or_schemaless' }
  const left = withPathInputs(inputsLeftOf(records, elsewhere, tested), template)
  return { kind: 'closed_schema', left }
}

/**
 * Whether the settling verdicts behind `probes` leave no input there owed: never where nothing declares the inputs. A declared parameter is owed until a verdict
 * names it, even when it is the only input; any other last one may be what a verdict that names none tested.
 */
function closesInputs(probes: readonly ProbedInput[], arity: InputArity): boolean {
  if (arity.kind === 'open_or_schemaless') return false
  const { left } = arity
  if (probes.length === 0 || left.kind === 'unread' || left.declared > 0) return false
  return left.observed <= (probes.some(p => p.kind === 'unattributed') ? 1 : 0)
}

/** Each settling verdict answers the families its oracle's routes ask (none for an oracle no route speaks for). */
function settledCoverageOf(
  o: Pick<SurfaceOperationRecord, 'answers' | 'proofs'>,
  arityOf: (tested: readonly ParamName[]) => InputArity,
): SettledCoverage {
  const settling = o.proofs.flatMap(proof =>
    proofFamiliesOf(proof.oracle)
      .filter(family => isSettling(proof, family))
      .map(family => ({ proof, family })),
  )
  const claims = settling.map(({ proof, family }) => settledClaimOf(family, proof))
  const families = [...new Set(claims.map(c => c.family))]
  const provedParams = settling.flatMap(({ proof: { probedInput }, family }) =>
    probedInput?.kind === 'params' ? probedInput.params.map(param => ({ param, family })) : [],
  )
  const probes = claims.flatMap(c => (c.scope === 'input' ? [c.probed] : []))
  const arity = arityOf(probes.flatMap(p => (p.kind === 'params' ? p.params : [])))
  const isInputClosed = closesInputs(probes, arity)
  const closed = new Set(
    claims.filter(c => c.scope !== 'input' || isInputClosed).map(c => c.family),
  )
  const probed = new Set(
    claims.flatMap(c => (c.scope === 'object' ? [canonicalPersonaId(c.persona)] : [])),
  )
  const tried = new Set(
    o.proofs.filter(p => p.verdict.kind !== 'host_unarmed').flatMap(p => proofFamiliesOf(p.oracle)),
  )
  const served = o.answers.filter(a => is2xx(a.status))
  const unjudgedPersonas = [...new Set(served.map(a => a.persona))].filter(
    p => !probed.has(canonicalPersonaId(p)),
  )
  const outstanding = OPEN_ON_EVERY_OPERATION.filter(
    family => !closed.has(family) || (family === 'authz' && unjudgedPersonas.length > 0),
  )
  const untried = outstanding.filter(family => !tried.has(family))
  const unproved = OPEN_ON_EVERY_OPERATION.filter(family => !closed.has(family))
  return { families, unproved, unjudgedPersonas, outstanding, untried, provedParams }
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
      .map(drawn => personasDrawing(drawn, is2xx))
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

/** The distinct routes the redirects among `answers` pointed at, first-seen order. */
const locationsOf = (answers: readonly SurfaceAnswer[]): string[] => [
  ...new Set(answers.filter(a => isRedirect(a.status)).flatMap(a => a.locationTemplate ?? [])),
]

const idCountOf = (template: string): number =>
  template.split('/').filter(segment => segment === ':id').length

/**
 * Whether a redirect says more than "sign in first" about the operation at `template`. A signed-in persona's always does.
 * A signed-out one does when it leaves the origin or hands over a value (a query or fragment, or an id or token segment
 * the request did not have), unless it points back at the same path or the host read its full target as a sign-in
 * (`RedirectTargetFact.bounce`). A value handed to another origin always tells, an identity provider's included.
 */
function isTellingRedirect(a: SurfaceAnswer, template: string): boolean {
  if (!isRedirect(a.status)) return false
  if (a.authenticated) return true
  const to = a.locationTemplate
  if (to === null || to === template) return false
  const carriesValue = a.locationCarriesValue === true
  const target = a.redirectTarget
  if (target?.relation === 'cross_origin' && carriesValue) return true
  if (target?.bounce === 'sign_in') return false
  return to.includes('://') || carriesValue || idCountOf(to) > idCountOf(template)
}

function personaCoverageOf(answers: readonly SurfaceAnswer[], template: string): PersonaCoverage {
  if (crossPersonasOf(answers).length > 0) return 'cross_persona_2xx'
  if (personasDrawing(answers, is2xx).length > 0) return 'single_persona_2xx'
  return answers.some(a => isTellingRedirect(a, template)) ? 'redirect_only' : 'unserved'
}

const servedOwnersOf = (
  answers: readonly SurfaceAnswer[],
  { unjudgedPersonas }: SettledCoverage,
): ServedOwner[] =>
  unjudgedPersonas.flatMap((prober): ServedOwner[] => {
    const drawn = answers.filter(a => a.persona === prober && is2xx(a.status))
    const owners = [...new Set(drawn.flatMap(a => a.attestedOwners))]
    if (owners.length === 0) return [{ prober, owner: { kind: 'unattested' } }]
    return owners.map(persona => ({ prober, owner: { kind: 'attested', persona } }))
  })

function proberOwnerPairsOf(
  observed: readonly Pick<SurfaceProof | SurfaceAnswer, 'persona' | 'attestedOwners'>[],
): ProberOwnerPair[] {
  const pairs = observed.flatMap(({ persona: prober, attestedOwners }) =>
    attestedOwners.map(attestedOwner => ({ prober, attestedOwner })),
  )
  return [...new Map(pairs.map(p => [JSON.stringify([p.prober, p.attestedOwner]), p])).values()]
}

/** `null` once every asked family is settled. */
function openRowOf(
  origin: CanonicalOrigin,
  { key, template }: SurfaceOperation,
  { wireObservedServedIdParams, answers, proofs, settled }: ServedIdVariant,
  coverage: ParamCoverage,
): OpenOperationRow | null {
  const outstandingProofFamilies = settled.outstanding
  if (outstandingProofFamilies.length === 0) return null
  const statuses = new Map<string, Set<number>>()
  for (const { persona, status } of answers)
    statuses.set(persona, (statuses.get(persona) ?? new Set()).add(status))
  const { method, path } = splitLeadOperationKey(key)
  return {
    method,
    pathTemplate: path,
    origin,
    wireObservedServedIdParams,
    answeringPersonas: Object.fromEntries([...statuses].map(([p, drawn]) => [p, [...drawn]])),
    personaCoverage: personaCoverageOf(answers, template),
    redirectLocations: locationsOf(answers),
    proveAttempts: proofs.reduce((sum, p) => sum + p.attempts, 0),
    proberOwnerPairs: proberOwnerPairsOf([...proofs, ...answers]),
    servedOwners: servedOwnersOf(answers, settled),
    outstandingProofFamilies,
    untriedProofFamilies: settled.untried,
    unsentParams: coverage.unsent,
    exploredOnlyParams: coverage.exploredOnly,
  }
}

/** `METHOD /template[?name=:id]` of a row: its operation and the served-id parameters it was sent with. */
const spelledRowOf = ({ op, wireObservedServedIdParams }: UnprovedOperationRow): string =>
  withServedIdParams(op, wireObservedServedIdParams)

/** The one key every list closes a row by: its origin, method, path template and served-id parameters. */
const rowKeyOf = (row: UnprovedOperationRow): string => placeOf(row.origin, spelledRowOf(row))

/** Whether this run saw the operation answered `2xx` or by a redirect. */
const isServed = (o: SurfaceOperationRecord): boolean =>
  o.answers.some(a => a.phase !== 'prior_run' && (is2xx(a.status) || isRedirect(a.status)))

/** The refusals that show an operation is there: of the sender (`401` / `403`), its input (`400` / `422`) or the method. */
const REFUSED_THERE: ReadonlySet<number> = new Set([400, 401, 403, 405, 422])

/**
 * Whether this run's answers alone hold the operation open, whoever named it: served, refused, or a `404` some persona of
 * `roster` has not been tried against (an app may hide from one persona what it serves another).
 */
function isAdmitted(o: SurfaceOperationRecord, roster: readonly string[]): boolean {
  if (isServed(o)) return true
  const answers = o.answers.filter(a => a.phase !== 'prior_run')
  if (answers.some(a => REFUSED_THERE.has(a.status))) return true
  if (!answers.some(a => a.status === 404)) return false
  const answered = new Set(answers.map(a => canonicalPersonaId(a.persona)))
  return roster.some(persona => !answered.has(canonicalPersonaId(persona)))
}

/** `roster`: every persona id of the run. */
export function unprovedOperationsOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
  params: ParamFrontier,
  roster: readonly string[],
): UnprovedOperations {
  const refusals = refusalsByPlace(operations)
  const refusedSomewhere = refusedPersonasOf(operations)
  const spellingsOf = mountedSpellingsOf(operations, mounts)
  const spelled = operations.map(o => ({ o, mounted: spellingsOf(o) }))
  /** Every record that spells an operation: its own, and each unmounted spelling that stands for it. */
  const declarers = new Map<string, SurfaceOperationRecord[]>()
  for (const { o, mounted } of spelled) {
    const stands = standsAsSpelled(mounted) ? [o.identity] : mounted
    for (const { operation } of stands) {
      const place = placeOf(o.identity.origin, operation.key)
      const known = declarers.get(place)
      if (known === undefined) declarers.set(place, [o])
      else known.push(o)
    }
  }
  // Keyed by `rowKeyOf`: a route the source spells both unmounted and mounted is one row.
  const sourceRoutes = new Map<string, UnprovedOperationRow>()
  const crossPersona2xx: CrossPersonaRow[] = []
  const signalled: SinglePersonaRow[] = []
  const oneSided: SinglePersonaRow[] = []
  const redirectOnly: RedirectOnlyRow[] = []
  const deleteBesideCollection403 = new Map<string, RefusedCollectionRow>()
  const partlyJudged: PartlyJudgedRow[] = []
  // Keyed by `rowKeyOf`: a route spelled both unmounted and mounted is one row, with the mounted one's facts.
  const open = new Map<string, OpenOperationRow>()
  const variantsOf = (
    record: SurfaceOperationRecord | null,
    origin: CanonicalOrigin,
    at: SurfaceOperation,
  ): ServedIdVariant[] => {
    const records = new Set(declarers.get(placeOf(origin, at.key)))
    if (record !== null) records.add(record)
    const spelledBy = [...records]
    return servedIdVariantsOf(record, (elsewhere, tested) =>
      inputArityOf(spelledBy, at.template, elsewhere, tested),
    )
  }
  for (const { o, mounted } of spelled) {
    const { origin, operation } = o.identity
    const own = variantsOf(o, origin, operation)
    // What the spelling stands for: each mounted operation with its own variants, unless the row stands as spelled.
    const asSpelled = standsAsSpelled(mounted)
    const named = asSpelled
      ? [{ operation, variants: own }]
      : mounted.map(m => ({
          operation: m.operation,
          variants: variantsOf(m.record, origin, m.operation),
        }))
    if (o.sources.length > 0 || isAdmitted(o, roster))
      for (const { operation: at, variants } of named) {
        const declaredBy = declarers.get(placeOf(origin, at.key)) ?? []
        for (const variant of variants) {
          const { provedParams } = variant.settled
          const coverage = params.coverageOn(declaredBy, origin, at.key, provedParams)
          const openRow = openRowOf(origin, at, variant, coverage)
          if (openRow !== null) open.set(rowKeyOf({ op: at.key, ...openRow }), openRow)
        }
      }
    const access = isStateChangingMethod(operation.method) ? 'write' : 'read'
    for (const { wireObservedServedIdParams, answers, settled } of own) {
      const row = { op: operation.key, origin, wireObservedServedIdParams }
      const { families: judged, unproved, unjudgedPersonas, outstanding } = settled
      if (judged.length > 0 && (unproved.length > 0 || unjudgedPersonas.length > 0))
        partlyJudged.push({ ...row, judged, unproved, unjudgedPersonas })
      if (!outstanding.includes('authz')) continue
      const served = servedPersonasOf(answers)
      // Served here, so never refused here: any refusal is another operation's.
      const refusedElsewhere = served.filter(
        p => unjudgedPersonas.includes(p) && refusedSomewhere.has(p),
      )
      const live = liveAnswersOf(answers)
      const cross = crossPersonasOf(live)
      if (cross.length > 0) {
        crossPersona2xx.push({ ...row, access, personas: cross, refusedElsewhere })
      } else if (served.length > 0) {
        const otherPersonas = personasAnswered(answers, () => true).filter(p => !served.includes(p))
        const rows = isCrossPersonaSignal(answers, served) ? signalled : oneSided
        rows.push({
          ...{ ...row, access, personas: served },
          ...{ otherPersonas, refusedElsewhere },
        })
      } else if (personaCoverageOf(live, operation.template) === 'redirect_only' && asSpelled)
        redirectOnly.push({
          ...{ ...row, access, personas: personasDrawing(live, isRedirect) },
          locations: locationsOf(live),
        })
    }
    if (!own.some(isAuthzOpen)) continue
    for (const { operation: at, variants } of named) {
      const collection = at.template.slice(0, -ITEM_SUFFIX.length) || '/'
      const refused =
        at.method === 'DELETE' && at.template.endsWith(ITEM_SUFFIX)
          ? refusals.get(placeOf(origin, collection))
          : undefined
      for (const { wireObservedServedIdParams } of variants.filter(isAuthzOpen)) {
        const listed = { op: at.key, origin, wireObservedServedIdParams }
        if (o.sources.includes('source_attested')) sourceRoutes.set(rowKeyOf(listed), listed)
        if (refused === undefined) continue
        const refusedPersonas = [...refused]
        deleteBesideCollection403.set(rowKeyOf(listed), { ...listed, collection, refusedPersonas })
      }
    }
  }
  return {
    sourceRoutes: [...sourceRoutes.values()],
    crossPersona2xx,
    singlePersona2xx: [...signalled, ...oneSided],
    redirectOnly,
    deleteBesideCollection403: [...deleteBesideCollection403.values()],
    partlyJudged,
    open: [...open.values()],
  }
}

/** An open row's operation, as {@link UnprovedOperationRow.op} spells it. */
export const openOpOf = ({ method, pathTemplate }: OpenOperationRow): string =>
  `${method} ${pathTemplate}`

/** The rows of `open` answered `2xx`. */
export const openServedOf = (open: readonly OpenOperationRow[]): OpenOperationRow[] =>
  open.filter(({ personaCoverage: c }) => c === 'cross_persona_2xx' || c === 'single_persona_2xx')

/** The rows of `open` answered by a telling redirect and never `2xx`. */
export const openRedirectedOf = (open: readonly OpenOperationRow[]): OpenOperationRow[] =>
  open.filter(r => r.personaCoverage === 'redirect_only')

/**
 * The rows of `open` that acted on a request: the ones answered `2xx`, and the writes answered `302` / `303` alone, as
 * Post/Redirect/Get answers a write it carried out (a `307` / `308` only moves the request on).
 */
export const openActedOf = (open: readonly OpenOperationRow[]): OpenOperationRow[] => [
  ...openServedOf(open),
  ...openRedirectedOf(open).filter(
    r =>
      isStateChangingMethod(r.method) &&
      Object.values(r.answeringPersonas).some(drawn => drawn.some(s => s === 302 || s === 303)),
  ),
]

/** The writes among `openActedOf`, each with a family no prove round reached a verdict on. */
export const untriedWritesOf = (open: readonly OpenOperationRow[]): OpenOperationRow[] =>
  openActedOf(open).filter(
    r => isStateChangingMethod(r.method) && r.untriedProofFamilies.length > 0,
  )

/**
 * Each row's operation. The origin follows it (` @<origin>`) only when the rows span several, for then the operation
 * alone does not name the row.
 */
export function opNamesOf(rows: readonly UnprovedOperationRow[]): string[] {
  const isMultiOrigin = new Set(rows.map(r => r.origin)).size > 1
  return rows.map(r => (isMultiOrigin ? `${spelledRowOf(r)} @${r.origin}` : spelledRowOf(r)))
}

/** `N [DELETE /a/:id; DELETE /b/:id]`, every row named; `''` when there is none. */
export function renderNamedRows(rows: readonly UnprovedOperationRow[]): string {
  if (rows.length === 0) return ''
  return `${rows.length} [${opNamesOf(rows).join('; ')}]`
}

export function unprovedTallyOf(u: UnprovedOperations): UnprovedTally {
  return {
    sourceRoutes: u.sourceRoutes.length,
    deleteBesideCollection403: u.deleteBesideCollection403.length,
    rows: u,
  }
}
