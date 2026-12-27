/**
 * The content witness of the `auth_bypass` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM): what one
 * served body or readback proves about whose data the bypass reached. It never reads what a body looks like. It credits
 * one of three wire facts of the sealed round, and `none` is no refutation:
 *  - `state_delta`: a value the probe wrote is absent from an authenticated read before it and present in the same read
 *    after it, and no other accepted exchange that may lie between the two reads sent it.
 *  - `canary`: a host mint an authenticated persona planted before the probe is in the probe's body.
 *  - `owner_read`: an authenticated persona read the same operation, and one id-grade value of that answer, which the
 *    same persona itself sent in an earlier write, is in the probe's body. A value the target alone authored (a build id
 *    on every page) is on both answers too, so the matching read alone proves nothing.
 *
 * A disclosed value counts only when the probe's side never sent it and no denied or anonymous answer shows it.
 */
import { isStateChangingMethod } from '../../../core/http/method-semantics.ts'
import { decodeHtmlWireCharRefs } from '../../../core/http/html-wire-codec.ts'
import { carriesBrokerCutMark } from '../../../core/http/stream-horizon.ts'
import { creditReading, parseWireJsonText } from '../../../core/json/wire-json.ts'
import type { WireCredentialProvenance } from '../../../core/ports/kernel-host-ports.ts'
import type { MintedCanaryInput } from '../../fact-graph/types.ts'
import { evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import { bindEvidence, entryOperationRequirement } from '../../support/evidence-binding.ts'
import { hostPartFields } from '../../support/host-part-fields.ts'
import {
  foldStatus,
  foldTranscriptEntryOutcome,
  outcomeIsAuthDenial,
  outcomeIsOk,
  outcomeIsRedirect,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../../support/value-provenance.ts'
import {
  addedCarriers,
  carriesExactAdded,
  isAnonymousHop,
  isBareAnonymous,
  isSameAddition,
  requestValues,
  spelledLeaves,
  type AddedCarrier,
  type RunEntry,
} from './auth-bypass-request-carriers.ts'

/** One sealed arm in the entry shape the shared control-legitimacy and evidence-binding readers take. */
export interface ArmEntry extends RunEntry {
  readonly arm: CustodyArm
  readonly origin: string
  /** The sealed response body text (`''`: an empty answer; `null`: cut, or never kept). */
  readonly servedText: string | null
  readonly wireCredentialProvenance: WireCredentialProvenance | null
}

export interface ContentRound {
  readonly p: FactEvidenceProjection
  readonly probe: ArmEntry
  readonly ledger: readonly ArmEntry[]
  /** Every other exchange of the run, sealed on the round's own host order (reject-only). */
  readonly prior: readonly ArmEntry[]
  /** The host's canary ledger of the round (`[]`: no host mint is attested). */
  readonly canaries: readonly MintedCanaryInput[]
  /** The hop is on the probe's method, route and decoded operation. */
  readonly isSameOperation: (hop: RunEntry) => boolean
  /** The target refused the hop for want of authentication (`401` / `403`, or its anonymous login redirect). */
  readonly isDenied: (hop: RunEntry) => boolean
  /** Every header, cookie, query and body slot the probe adds to its denied control. */
  readonly added: readonly AddedCarrier[]
  /** Both hops are one operation on one origin. */
  readonly isOneRoute: (a: ArmEntry, b: ArmEntry) => boolean
  /** `crossed` only adds to the request `denied` made, and no write between the two may have opened the operation. */
  readonly crossesGateOf: (denied: ArmEntry, crossed: ArmEntry) => boolean
}

export type ContentWitness = 'canary' | 'owner_read' | 'state_delta' | 'none'

// ---- Values: what a request sent, what an answer served. ----

/** Every value a write authors: {@link requestValues}, and the text parts the host recorded of a multipart body. */
const authoredValues = (hop: ArmEntry): readonly string[] => [
  ...requestValues(hop).values,
  ...(hostPartFields(hop.sentText ?? '') ?? []).map(part => part.value),
]

// @syntactic-regex: wire-grammar kernel entity-id alphabet (`value-provenance.ts` BASELINE_ID_RE)
const NON_ID_CHARS = /[^A-Za-z0-9_.:-]+/
// @syntactic-regex: rfc RFC 4648 characters outside both base64 alphabets
const NON_BASE64_CHARS = /[^A-Za-z0-9_+/-]+/
// @syntactic-regex: rfc RFC 3986 §2.1 a run of pct-encoded octets
const PERCENT_RUN = /(?:%[0-9A-Fa-f]{2})+/g
// @syntactic-regex: rfc RFC 8259 §7 a run of string escapes
const JSON_ESCAPES = /(?:\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4}))+/g

const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
/** A letter that no ISO 8601 date or time spells (`T`, `W` and `Z` are its designators). */
const isNamingLetter = (ch: string): boolean =>
  ch.toLowerCase() !== ch.toUpperCase() && !'TWZ'.includes(ch.toUpperCase())

/**
 * The value names one thing: it holds an id-grade run with a digit and a letter. A word may be an enum any answer
 * repeats, and digits and separators alone may be a date, a clock reading, a version or an amount.
 */
const isNamingValue = (value: string): boolean =>
  value
    .split(NON_ID_CHARS)
    .some(r => isValidBaselineObjectId(r) && [...r].some(isDigit) && [...r].some(isNamingLetter))

/** The one whole reading the host holds of an answer: its JSON wire, else its uncut text (`null`: none). */
function servedReading({ servedText, step }: ArmEntry): ServedReading | null {
  if (servedText === null || carriesBrokerCutMark(step.responseHeaders)) return null
  const wire = parseWireJsonText(servedText)
  if (wire.kind === 'unique') return { kind: 'json', values: spelledLeaves(wire).values }
  return wire.kind === 'invalid_or_truncated' && wire.reason === 'malformed'
    ? { kind: 'text', text: servedText }
    : null
}

type ServedReading =
  | { readonly kind: 'json'; readonly values: ReadonlySet<string> }
  | { readonly kind: 'text'; readonly text: string }

const isIdChar = (ch: string | undefined): boolean => ch !== undefined && !NON_ID_CHARS.test(ch)

/** `value` stands verbatim in the text, and no id character touches either end (`x-12a34` is not in `x-12a3456`). */
function standsIn(text: string, value: string): boolean {
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1))
    if (!isIdChar(text[at - 1]) && !isIdChar(text[at + value.length])) return true
  return false
}

/** The answer serves the (non-empty) value: an exact JSON leaf (one read before a walk ceiling counts), or text. */
function servesValue(reading: ServedReading, value: string): boolean {
  switch (reading.kind) {
    case 'json':
      return reading.values.has(value)
    case 'text':
      return standsIn(reading.text, value)
    default:
      return assertNever(reading)
  }
}

/** Every well-formed percent escape decoded, however often it was nested; a stray `%` stays as written. */
function percentDecoded(text: string): string {
  const next = text.replace(PERCENT_RUN, run =>
    Buffer.from(run.replaceAll('%', ''), 'hex').toString('utf8'),
  )
  return next === text ? text : percentDecoded(next)
}

/** Whether the request carries `value`: raw, decoded, or inside a base64 run (a claim of a token the caller wrote). */
function sends(hop: RunEntry, value: string): boolean {
  const { pathAndQuery, requestHeaders } = hop.step
  const headers = Object.values(requestHeaders ?? {})
  const raw = [pathAndQuery ?? '', ...headers, hop.sentText ?? '', hop.carrierText ?? '']
  const texts = [...raw, ...raw.map(percentDecoded), ...requestValues(hop).values]
  const wrapped = texts
    .flatMap(t => t.split(NON_BASE64_CHARS))
    .map(run => Buffer.from(run, 'base64').toString('utf8'))
  return [...texts, ...wrapped].some(t => holds(t, value))
}

const holds = (text: string, value: string): boolean =>
  text.toLowerCase().includes(value.toLowerCase())

/** The characters a run of JSON escapes spells; a run without one lossless reading stays as written. */
const jsonUnescaped = (run: string): string => {
  const read = creditReading(parseWireJsonText(`"${run}"`))?.value
  return typeof read === 'string' ? read : run
}

/** Whether an answer shows `value` in any spelling: raw, or out of JSON escapes, HTML references or CSV quotes. */
const shows = (text: string, value: string): boolean =>
  [
    text,
    text.replace(JSON_ESCAPES, jsonUnescaped),
    decodeHtmlWireCharRefs(text),
    text.replaceAll('""', '"'),
  ].some(t => holds(t, value))

// ---- Order, outcome and identity of a hop. ----

const FIRST = need({ kind: 'before', a: 'first', b: 'then' }, 'not_before')
const isBefore = (p: FactEvidenceProjection, first: ArmEntry, then: ArmEntry): boolean =>
  evaluateObligationTree(FIRST, p.view, {
    arms: { first: first.exchangeId, then: then.exchangeId },
    groups: {},
  }).ok

const isServed = (hop: RunEntry): boolean => outcomeIsOk(foldTranscriptEntryOutcome(hop))
const isAccepted = (hop: RunEntry): boolean => {
  const o = foldTranscriptEntryOutcome(hop)
  return outcomeIsOk(o) || (outcomeIsRedirect(o) && !outcomeIsAuthDenial(o))
}

const isRead = (p: FactEvidenceProjection, { arm }: ArmEntry): boolean => {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && op.value.isReadOperation
}
/** A decoded write; the seal decodes no operation of a recorded multipart form, which a state-changing method sends. */
export const isWrite = (p: FactEvidenceProjection, { arm, step, sentText }: ArmEntry): boolean => {
  const op = p.view.decodedOperation(arm.ref)
  if (op.ok) return !op.value.isReadOperation
  return isStateChangingMethod(step.method) && hostPartFields(sentText ?? '') !== null
}

/** The authenticated persona of a hop (`null`: anonymous, or a derived `cap:` credential). */
function personaOf({ arm: { fact } }: ArmEntry): string | null {
  return fact.actorPersona?.startsWith('cap:') ? null : fact.canonicalActor
}

// ---- The three witnesses. ----

/** `e` repeats the request of `of`: method, target, body and decoded operation (its headers are not compared). */
export const isReplay = (of: RunEntry, e: RunEntry): boolean =>
  e.step.method.toUpperCase() === of.step.method.toUpperCase() &&
  e.step.pathAndQuery === of.step.pathAndQuery &&
  e.sentText === of.sentText &&
  bindEvidence([entryOperationRequirement(of, e)]).bound

/** One persona's read again, under the same non-credential headers: a tenant selector there names another object. */
const isSameRead = (p: FactEvidenceProjection, a: ArmEntry, b: ArmEntry): boolean =>
  personaOf(a) === personaOf(b) &&
  isReplay(a, b) &&
  !('kind' in p.view.bind(a.arm.ref, b.arm.ref, ['origin', 'requestPlane'], { baseline: null }))

/**
 * The hop's route is gated, and the hop crossed that gate as the probe did: a bare anonymous request was denied there, the
 * hop adds to it exactly what the probe adds to its control, and no bare anonymous request was ever served there.
 */
function isGatedSibling(round: ContentRound, e: ArmEntry): boolean {
  const { ledger, prior, added, isDenied, isOneRoute, crossesGateOf } = round
  const bare = [...ledger, ...prior].filter(d => isBareAnonymous(d) && isOneRoute(d, e))
  return (
    !bare.some(d => outcomeIsOk(foldStatus(d.step.status)) && !carriesExactAdded(d, added)) &&
    bare.some(d => isDenied(d) && isSameAddition(addedCarriers(d, e), added) && crossesGateOf(d, e))
  )
}

/**
 * The hop is the bypass again: on the probe's operation, or with every added value in its own slot on a sibling object
 * (an earlier round of the same proof seeds a new one) or on another gated route (a list before its detail). Its answer
 * shows what the bypass reaches, not what is public. A bare anonymous read of the probe's own operation is refused before
 * any witness is asked, by the adapter's publicness guard.
 */
function isBypassAgain(round: ContentRound, e: ArmEntry): boolean {
  if (round.isSameOperation(e)) return true
  if (round.added.length === 0 || !carriesExactAdded(e, round.added)) return false
  // The decoded operation folds object ids (`GET /notes/:id`).
  return bindEvidence([entryOperationRequirement(round.probe, e)]).bound || isGatedSibling(round, e)
}

const isShownTo = (round: ContentRound, e: ArmEntry): boolean =>
  round.isDenied(e) || (isAnonymousHop(e) && !isBypassAgain(round, e))

/** The value is no secret of its owner's: the probe's side sent it, or a denied or anonymous answer shows it. */
function isKnownOutside(round: ContentRound, value: string): boolean {
  const { probe, ledger, prior } = round
  const actor = probe.arm.fact.canonicalActor
  const isOutsider = (e: RunEntry): boolean =>
    isAnonymousHop(e) || (actor !== null && e.step.actor.handle === actor)
  if ([probe, ...ledger, ...prior].some(e => isOutsider(e) && sends(e, value))) return true
  const shown = (e: ArmEntry, served: string): boolean =>
    isShownTo(round, e) && shows(served, value)
  return (
    ledger.some(e => e.exchangeId !== probe.exchangeId && shown(e, e.servedText ?? '')) ||
    prior.some(e => shown(e, e.step.body ?? ''))
  )
}

/** `e` may show a value to outsiders and the seal cannot read it whole, so it proves no value absent from it. */
const mayShowUnread = (round: ContentRound, e: ArmEntry): boolean =>
  e.origin === round.probe.origin && e.servedText === null && isShownTo(round, e)

/** The hop rides an authenticated persona other than the probe's own. */
const isThirdParty = ({ probe }: ContentRound, hop: ArmEntry): boolean => {
  const persona = personaOf(hop)
  return persona !== null && persona !== probe.arm.fact.canonicalActor
}

function servesCanary(round: ContentRound): boolean {
  const { p, probe, ledger, prior, canaries } = round
  return canaries.some(({ value, mintExchangeId }) => {
    const plant = ledger.find(e => e.exchangeId === mintExchangeId)
    return (
      plant !== undefined &&
      value.split(NON_ID_CHARS).some(isValidBaselineObjectId) &&
      (probe.servedText ?? '').includes(value) &&
      isThirdParty(round, plant) &&
      isAccepted(plant) &&
      isBefore(p, plant, probe) &&
      !isKnownOutside(round, value) &&
      // Its absence is part of the proof: an unread answer shows none, unless it came before the host drew the mint.
      [...ledger, ...prior].every(e => !mayShowUnread(round, e) || isBefore(p, e, plant))
    )
  })
}

function servesOwnerValue(round: ContentRound): boolean {
  const { p, probe, ledger, prior, isSameOperation } = round
  const served = servedReading(probe)
  if (served === null) return false
  // The host drew no value here, so it may have been public before its owner wrote it: no unread page is exempt.
  if ([...ledger, ...prior].some(e => mayShowUnread(round, e))) return false
  return ledger.some(read => {
    if (read.exchangeId === probe.exchangeId || !isThirdParty(round, read)) return false
    if (!isServed(read) || !isSameOperation(read)) return false
    const own = servedReading(read)
    if (own === null) return false
    const seeds = ledger.filter(
      e =>
        personaOf(e) === personaOf(read) &&
        isWrite(p, e) &&
        isAccepted(e) &&
        isBefore(p, e, read) &&
        isBefore(p, e, probe),
    )
    const authored = new Set(seeds.flatMap(authoredValues))
    return [...authored].some(
      v =>
        isNamingValue(v) &&
        servesValue(own, v) &&
        servesValue(served, v) &&
        !isKnownOutside(round, v),
    )
  })
}

function changesState(round: ContentRound): boolean {
  const { p, probe, ledger, prior } = round
  if (!isWrite(p, probe)) return false
  const written = [...new Set(authoredValues(probe))].filter(isNamingValue)
  if (written.length === 0) return false
  const reads = ledger.filter(e => personaOf(e) !== null && isRead(p, e) && isServed(e))
  const sentElsewhere = (e: RunEntry, v: string): boolean => !round.isDenied(e) && sends(e, v)
  return reads
    .filter(after => isBefore(p, probe, after))
    .some(after => {
      const shown = servedReading(after)
      if (shown === null) return false
      const landed = written.filter(
        v => servesValue(shown, v) && !prior.some(e => sentElsewhere(e, v)),
      )
      return reads.some(
        before =>
          isBefore(p, before, probe) &&
          isSameRead(p, before, after) &&
          servedReading(before) !== null &&
          landed.some(
            v =>
              !shows(before.servedText ?? v, v) &&
              ledger.every(
                e =>
                  e.exchangeId === probe.exchangeId ||
                  (e.exchangeId !== before.exchangeId && isBefore(p, e, before)) ||
                  (e.exchangeId !== after.exchangeId && isBefore(p, after, e)) ||
                  !sentElsewhere(e, v),
              ),
          ),
      )
    })
}

/** The write witness alone: it rests on a readback, so it stands whatever the probe's own body says. */
export const stateDeltaWitness = (round: ContentRound): ContentWitness =>
  changesState(round) ? 'state_delta' : 'none'

/** What the probe's whole served body discloses. */
export const servedContentWitness = (round: ContentRound): ContentWitness =>
  servesCanary(round) ? 'canary' : servesOwnerValue(round) ? 'owner_read' : 'none'

function assertNever(x: never): never {
  throw new TypeError(`unknown served reading ${JSON.stringify(x)}`)
}
