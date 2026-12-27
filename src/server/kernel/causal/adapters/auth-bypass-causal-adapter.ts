/**
 * LKD W1a: the `auth_bypass` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM). A request the target
 * denies is served once the caller adds a value the target never issued: the caller, not a credential, opened the door.
 *
 * The proof is one differential over two sealed arms of one projection. Every guard only rejects:
 *  1. `R4-H-7`: the denied control is a `401` / `403` (or an attested anonymous login wall) on the probe's own method,
 *     route and decoded operation, it satisfies the control-legitimacy contract, and no recorded exchange shows the
 *     operation is open to a bare anonymous caller.
 *  2. `L7-Row7`: the probe strictly adds a header, query pair or body field. A control that already carries a principal,
 *     or is `403`, crosses an authorization or ordinary request difference unless a credential header changed.
 *  3. Own credential: a value the probe adds to its query / body, already sent on another exchange, is the prober's own;
 *     beside an earlier answer cut on the wire, a value it adds anywhere may be a key or code that answer issued.
 *  4. Substance: the served body has one whole host reading and holds data beyond the REST envelope grammar.
 *
 * The adapter alone decides the class, so it also owns the round's scope: every exchange sits on the target origin, no
 * bare anonymous caller reaches the operation, and the probe rides no derived `cap:` credential.
 *
 * Every arm, and the round ledger the guards scan, is the projection's: a fact the seal refused, or a body it cannot
 * read whole, rejects the proof, so missing evidence never reads as absence. The rest of the run (`priorRun`) only ever
 * rejects: a key issued or sent, or an open read served, before this round. The substance guard reads the registered
 * envelope and volatile-metadata grammars and leaf shapes; this module adds no key vocabulary of its own.
 */
import { carriesBrokerCutMark } from '../../../core/http/stream-horizon.ts'
import { htmlTokens } from '../../../core/http/html-wire-codec.ts'
import { isNonTransportRequestHeader } from '../../../core/http/rfc-transport-headers.ts'
import {
  creditReading,
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../../core/json/wire-json.ts'
import type { WireCredentialProvenance } from '../../../core/ports/kernel-host-ports.ts'
import { stepRequestBody } from '../../../core/receipts/recorded-request-body.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../../../oracle-spec.ts'
import {
  assertLegitimateControl,
  authBypassControlPrincipal,
  authBypassDenies,
  differentialCookiePairs,
  isAnonymousPathLeavingRedirect,
  transcriptEntryToControlExchange,
} from '../../../proof-kernel/control-legitimacy.ts'
import { normalizeRoutePath } from '../../../proof-kernel/control-route-template.ts'
import { evaluateMustBeNonPublicStage } from '../../../proof-kernel/publicness.ts'
import { bodyProbeAdditions } from '../../../proof-kernel/reflection.ts'
import { classifyErrorEnvelope, ENVELOPE_SLOT_FOLD } from '../../../protocol/operation-ir.ts'
import type { RawFactExchangeInput } from '../../fact-graph/types.ts'
import type { ImpactStep } from '../../ir/oracle-invariants-types.ts'
import { evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import {
  collectJsonLeavesBounded,
  isEmptyPage,
  isIdentifierKey,
  leafVisitor,
  walkJsonBounded,
  type BoundedJsonResult,
} from '../../support/bounded-json-walk.ts'
import { decodeUrlencodedPlane, type DecodedPair } from '../../support/decoded-request-plane.ts'
import { bindEvidence, entryOperationRequirement } from '../../support/evidence-binding.ts'
import { isEntryStub } from '../../support/hydrate-1.ts'
import { readStepJson } from '../../support/json-leaves.ts'
import { normalizeExchangeOrigin } from '../../support/origin-and-body-primitives.ts'
import { citedOriginGap } from '../../support/proof-receipt-origin-binding.ts'
import { rfc3339Parts } from '../../support/rfc3339-token.ts'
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
import { isVolatileMetadataLeaf, isVolatileStateKey } from '../../support/volatile-state-keys.ts'
import { sealedBodyText } from '../../wire-leaves.ts'
import { sealLedger } from './authz-causal-bridge.ts'

/** What the round is judged against, beside its own sealed ledger. */
interface AuthBypassScope {
  /** The origin every round exchange must sit on. */
  readonly targetOrigin: string
  /** Every other exchange of the run, as its fact log signed it (`[]`: the round is the whole run). Reject-only. */
  readonly priorRun: readonly PriorRunExchange[]
}

export interface AuthBypassCausalInput extends AuthBypassScope {
  /** The declared denied controls and served probes, each an arm this projection minted. */
  readonly controls: readonly CustodyArm[]
  readonly probes: readonly CustodyArm[]
}

export type AuthBypassCausalReject =
  | 'auth_bypass_arms_missing'
  | 'auth_bypass_arm_foreign'
  | 'auth_bypass_ledger_unsealed'
  | 'auth_bypass_control_not_denied'
  | 'auth_bypass_probe_not_served'
  | 'auth_bypass_operation_mismatch'
  | 'auth_bypass_control_illegitimate'
  | 'auth_bypass_differential_missing'
  | 'auth_bypass_principal_unchanged'
  | 'auth_bypass_own_credential'
  | 'auth_bypass_request_unread'
  | 'auth_bypass_body_trivial'
  | 'auth_bypass_body_matches_denial'
  | 'auth_bypass_handle_stub'
  | 'auth_bypass_body_unread'
  | 'auth_bypass_html_document'
  | 'auth_bypass_no_private_data'

export type AuthBypassDifferential = 'header' | 'query' | 'body'

export type AuthBypassCausalVerdict =
  | {
      readonly confirmed: true
      readonly controlExchangeId: string
      readonly probeExchangeId: string
      readonly differential: AuthBypassDifferential
    }
  | {
      readonly confirmed: false
      readonly rejectedBy: AuthBypassCausalReject
      /** The code of the shared kernel stage that refused the pair (`null`: a guard of this adapter did). */
      readonly stageCode: string | null
      readonly reason: string
    }

type Miss = Extract<AuthBypassCausalVerdict, { readonly confirmed: false }>
const no = (
  rejectedBy: AuthBypassCausalReject,
  reason: string,
  stageCode: string | null = null,
): Miss => Object.freeze({ confirmed: false, rejectedBy, stageCode, reason })

// ---- One sealed arm in the entry shape the shared control-legitimacy and evidence-binding readers take. ----

/** One exchange of the run as the reject-only scans read it: a sealed round arm, or a prior-run transcript entry. */
interface RunEntry {
  readonly exchangeId: string
  readonly origin?: string
  readonly step: ImpactStep
  /** The request body text (`''`: none; `null`: cut, or kept only as a pre-parsed record). */
  readonly sentText: string | null
  /** The recorded request envelope of a prior-run entry, for a body kept nowhere else. */
  readonly carrierText?: string
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null
}

/** A run exchange as the fact log's signed transcript records it (its body text is read here, never handed in). */
type PriorRunExchange = Omit<RunEntry, 'sentText'>

interface ArmEntry extends RunEntry {
  readonly arm: CustodyArm
  readonly origin: string
  /** The sealed response body text, as `sentText`. */
  readonly servedText: string | null
  readonly wireCredentialProvenance: WireCredentialProvenance | null
}

/** Names of the credentials the broker put on a persona hop (`null`: an anonymous hop attests none). */
function personaProvenance({ fact }: CustodyArm): WireCredentialProvenance | null {
  if (fact.canonicalActor === null) return null
  const custody = fact.wireAuthCustody
  const atoms = custody?.wireCredentialAtoms ?? []
  const binding = custody?.hostPersonaBinding
  const bound = new Set<string>(binding?.kind === 'persona' ? binding.atomHmacs : [])
  const names = (carrier: 'header' | 'cookie', vault: boolean | null): string[] =>
    atoms
      .filter(a => a.carrier === carrier && (vault === null || bound.has(a.valueHmac) === vault))
      .map(a => a.name)
  return {
    authenticated: true,
    source: 'persona_vault',
    sources: ['persona_vault'],
    personaHandle: fact.canonicalActor,
    session: null,
    headerNames: [...new Set([...names('header', null), ...fact.attestedAuthHeaders])],
    cookieNames: names('cookie', null),
    vaultCookieNames: names('cookie', true),
    jarCookieNames: names('cookie', false),
    vaultHeaderNames: names('header', true),
    callerAuthHeaderNames: names('header', false),
    authMutated: (custody?.livenessAblatedAtomHmac ?? null) !== null,
  }
}

function entryOf(p: FactEvidenceProjection, arm: CustodyArm, role: ImpactStep['arm']): ArmEntry {
  const { fact } = arm
  const sentText = sealedBodyText(p.view, arm.ref, 'request')
  const servedText = sealedBodyText(p.view, arm.ref, 'response')
  const json = servedText === null ? undefined : creditReading(parseWireJsonText(servedText))?.value
  return {
    arm,
    exchangeId: fact.exchangeId,
    origin: fact.origin,
    sentText,
    servedText,
    wireCredentialProvenance: personaProvenance(arm),
    step: {
      id: fact.exchangeId,
      arm: role,
      method: fact.method,
      pathAndQuery: fact.pathAndQuery,
      route: fact.pathAndQuery.split('?')[0]!,
      status: fact.status,
      actor: {
        handle: fact.canonicalActor,
        role: null,
        tenant: fact.tenant,
        auth: 'unknown',
        sameSite: null,
      },
      ...(json === undefined ? {} : { json }),
      ...(servedText === null ? {} : { body: servedText }),
      ...(sentText ? { requestBody: sentText } : {}),
      requestHeaders: { ...fact.requestHeaders },
      responseHeaders: { ...fact.responseHeaders },
    },
  }
}

// ---- Guard 1 (R4-H-7): a legitimate denied control of a gated operation. ----

const sameOperation = (control: RunEntry, probe: RunEntry): boolean =>
  control.step.method.toUpperCase() === probe.step.method.toUpperCase() &&
  normalizeRoutePath(control.step.pathAndQuery) === normalizeRoutePath(probe.step.pathAndQuery) &&
  bindEvidence([entryOperationRequirement(probe, control)]).bound

/**
 * `e` is another declared probe of this round on the probe's operation, and the probe rides no persona or cookie: the
 * anonymous-ablation stage has judged it, and alone reads whether its `2xx` is a value-gated second bypass.
 */
const ablationJudged = (control: ArmEntry, probe: ArmEntry, e: RunEntry): boolean =>
  'arm' in e &&
  e.step.arm === 'probe' &&
  e.exchangeId !== probe.exchangeId &&
  probe.step.actor.handle === null &&
  !Object.keys(probe.step.requestHeaders ?? {}).some(k => k.trim().toLowerCase() === 'cookie') &&
  sameOperation(control, e)

function controlMiss(control: ArmEntry, probe: ArmEntry, run: readonly RunEntry[]): Miss | null {
  if (!sameOperation(control, probe))
    return no(
      'auth_bypass_operation_mismatch',
      "the denied control is not the probe's method, route and decoded operation",
    )
  const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')
  if (!spec) return no('auth_bypass_control_illegitimate', 'no registered auth_bypass spec')
  const legit = assertLegitimateControl({
    spec,
    control: transcriptEntryToControlExchange(control),
    probe: transcriptEntryToControlExchange(probe),
    allEntries: run.map(transcriptEntryToControlExchange),
    requireAnonymousAblation: true,
  })
  if (!legit.ok) return no('auth_bypass_control_illegitimate', legit.reason, legit.rejectedBy)
  // A surface any bare anonymous caller of the run already reached is public: its denied control gates nothing.
  const steps = run.filter(e => !ablationJudged(control, probe, e)).map(e => e.step)
  const open = evaluateMustBeNonPublicStage({ spec, steps, probe: probe.step })
  return open.passed ? null : no('auth_bypass_control_illegitimate', open.reason, 'publicness')
}

// ---- Guard 2 (L7-Row7): what the probe changed, and under which principal. ----

type Values = ReadonlyMap<string, readonly string[]>
function groupPairs(pairs: readonly DecodedPair[], fold: boolean): Values {
  const out = new Map<string, string[]>()
  for (const [k, v] of pairs) {
    const key = fold ? k.trim().toLowerCase() : k
    out.set(key, [...(out.get(key) ?? []), v])
  }
  return out
}

/** Whether the probe only adds filled pairs; `null` once a filled control pair changed or a changed key repeats. */
function strictAdditions(control: Values, probe: Values): boolean | null {
  let added = false
  for (const key of new Set([...control.keys(), ...probe.keys()])) {
    const c = control.get(key) ?? []
    const q = probe.get(key) ?? []
    if (c.length === q.length && c.every((v, i) => v === q[i])) continue
    if (c.some(v => v.trim() !== '') || q.length > 1) return null
    if (key.trim() !== '' && (q[0] ?? '').trim() !== '') added = true
  }
  return added
}

/** {@link strictAdditions} of the query under both `+` readings and both key foldings; an unreadable plane is `null`. */
function queryAdditions(control: string, probe: string): boolean | null {
  const raw = (target: string): string | null => {
    const at = target.indexOf('?')
    const query = at < 0 ? '' : target.slice(at + 1)
    return target.includes('#') || query.includes(';') || query.startsWith('?') ? null : query
  }
  const [c, q] = [raw(control), raw(probe)]
  if (c === null || q === null) return null
  let added = true
  for (const plus of ['form', 'literal'] as const) {
    const [cp, qp] = [decodeUrlencodedPlane(c, plus), decodeUrlencodedPlane(q, plus)]
    if (cp.kind !== 'pairs' || qp.kind !== 'pairs') return null
    for (const fold of [false, true]) {
      const r = strictAdditions(groupPairs(cp.pairs, fold), groupPairs(qp.pairs, fold))
      if (r === null) return null
      added &&= r
    }
  }
  return added
}

/** Each non-transport header value, or cookie pair value, the probe sends and the control does not. */
function addedHeaderValues(control: ArmEntry, probe: ArmEntry): readonly string[] {
  // Every copy of a name counts, though graph integrity already refused a repeated one.
  const valuesOf = (e: ArmEntry, name: string): string =>
    Object.entries(e.arm.fact.requestHeaders)
      .filter(([k]) => k.trim().toLowerCase() === name)
      .map(([, v]) => v.trim())
      .join('\n')
  return Object.entries(probe.arm.fact.requestHeaders).flatMap(([raw, value]) => {
    const name = raw.trim().toLowerCase()
    if (!isNonTransportRequestHeader(name)) return []
    const base = valuesOf(control, name)
    if (name === 'cookie') return differentialCookiePairs(base, value).map(([, v]) => v)
    return value.trim() !== '' && value.trim() !== base ? [value.trim()] : []
  })
}

function differentialOf(control: ArmEntry, probe: ArmEntry): AuthBypassDifferential | null {
  const query = queryAdditions(control.arm.fact.pathAndQuery, probe.arm.fact.pathAndQuery)
  const body = bodyProbeAdditions(control.step, probe.step)
  if (query === null || body === null) return null
  const header = addedHeaderValues(control, probe).length > 0
  return header ? 'header' : query ? 'query' : body ? 'body' : null
}

/** An anonymous login wall: a path-leaving `3xx` whose target the codec reads as an auth sink (the `3xx` of a `401`). */
function isLoginWall(control: ArmEntry, probe: ArmEntry): boolean {
  const o = foldTranscriptEntryOutcome(control)
  return (
    o.kind === 'redirect' &&
    o.redirect === 'auth_sink' &&
    isAnonymousPathLeavingRedirect(
      transcriptEntryToControlExchange(control),
      transcriptEntryToControlExchange(probe),
    )
  )
}

function principalMiss(
  control: ArmEntry,
  probe: ArmEntry,
  differential: AuthBypassDifferential,
): Miss | null {
  const principal = authBypassControlPrincipal(
    transcriptEntryToControlExchange(control),
    transcriptEntryToControlExchange(probe),
    control.arm.fact.canonicalActor !== null,
  )
  const unauthenticated =
    foldStatus(control.step.status).kind === 'unauthenticated' || isLoginWall(control, probe)
  const ordinary =
    (differential !== 'header' && !unauthenticated) ||
    (principal.authenticated && (differential !== 'header' || !principal.probeChanges))
  return ordinary
    ? no(
        'auth_bypass_principal_unchanged',
        `an authenticated or forbidden control and a ${differential} change under the same principal is an ` +
          'authorization or ordinary request difference',
      )
    : null
}

// ---- Guard 3: a value the prober itself already sent elsewhere is its own credential. ----

// @syntactic-regex: rfc RFC 8259 number: signed integer part, fraction, exponent
const JSON_NUMERAL = /^(-?(?:0|[1-9][0-9]*)(?:\.([0-9]+))?)(?:[eE]([+-]?[0-9]+))?$/
// @syntactic-regex: rfc RFC 8259 zeros an integer part never leads with
const LEADING_ZEROS = /^(-?)0+(?=[0-9])/
// @syntactic-regex: rfc RFC 8259 runs of characters no number holds
const NON_NUMERAL_CHARS = /[^0-9eE.+-]+/
// @syntactic-regex: wire-grammar kernel entity-id alphabet (`value-provenance.ts` BASELINE_ID_RE)
const NON_ID_CHARS = /[^A-Za-z0-9_.:-]+/
const carriesIdGradeRun = (v: string): boolean =>
  v.split(NON_ID_CHARS).some(isValidBaselineObjectId)

/** `spelled`, plus the plain digits of an integer spelled with a fraction or exponent (`1.5e1` is `15`), off the text. */
function leafReadings(spelled: string): readonly string[] {
  const m = JSON_NUMERAL.exec(spelled)
  if (m === null) return [spelled]
  const digits = m[1]!.replace('.', '')
  const shift = Number(m[3] ?? 0) - (m[2]?.length ?? 0)
  let end = digits.length
  while (end > 1 && digits[end - 1] === '0') end -= 1
  const trailingZeros = shift + digits.length - end
  // Three trailing zeros are no id (`isValidBaselineObjectId`), so a larger exponent is never expanded.
  if (trailingZeros < 0 || trailingZeros > 2) return [spelled]
  const plain = shift < 0 ? digits.slice(0, shift) : digits.padEnd(digits.length + shift, '0')
  return [spelled, plain.replace(LEADING_ZEROS, '$1')]
}

interface RequestValues {
  readonly values: ReadonlySet<string>
  /** `false`: a plane has no whole, lossless reading, so `values` may miss one. */
  readonly whole: boolean
}

/** Every query and body value of a request as spelled, each urlencoded plane under both `+` readings. */
function requestValues(e: RunEntry): RequestValues {
  const values = new Set<string>()
  let whole = true
  const readPlane = (text: string): void => {
    for (const plus of ['form', 'literal'] as const) {
      const plane = decodeUrlencodedPlane(text, plus)
      if (plane.kind === 'unreadable') whole = false
      const pairs = plane.kind === 'pairs' ? plane.pairs : plane.segmentPairs
      for (const [, v] of pairs) values.add(v)
    }
  }
  const pathAndQuery = e.step.pathAndQuery ?? ''
  const at = pathAndQuery.indexOf('?')
  if (at >= 0) readPlane(pathAndQuery.slice(at + 1))
  if (e.sentText === null) return { values, whole: false }
  const text = e.sentText.trim()
  if (text === '') return { values, whole }
  const wire = parseWireJsonText(text)
  if (wire.kind === 'unique') {
    const leaves = collectJsonLeavesBounded(spelledJsonReading(wire))
    if (leaves.kind === 'exhausted') return { values, whole: false }
    for (const { value } of leaves.value) {
      const spelled = typeof value === 'string' ? readSpelledLeaf(value)?.spelling : String(value)
      if (spelled === undefined) whole = false
      else values.add(spelled)
    }
    return { values, whole }
  }
  values.add(text)
  if (wire.kind !== 'invalid_or_truncated' || wire.reason !== 'malformed') whole = false
  else if (text.includes('=')) readPlane(text)
  return { values, whole }
}

const PROBE_FIRST = need({ kind: 'before', a: 'probe', b: 'other' }, 'other_not_after_probe')

/** A served answer the seal cannot read whole: it may have issued the very value the probe adds. */
function mayHideIssuedValue({ servedText, step }: ArmEntry): boolean {
  const o = foldStatus(step.status)
  return servedText === null && (outcomeIsOk(o) || outcomeIsRedirect(o))
}

/** Below this a value is a flag or a counter (`1`, `v2`), short enough to guess: nobody needs it issued. */
const MIN_ISSUED_CODE_CHARS = 4
const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
/** A dotted IPv4 address (`x-forwarded-for: 127.0.0.1`): it names a host, and no answer issues one as a key. */
function isIpv4(run: string): boolean {
  const octets = run.split('.')
  return (
    octets.length === 4 &&
    octets.every(o => o !== '' && o.length <= 3 && [...o].every(isDigit) && Number(o) <= 255)
  )
}

/**
 * The value, on any request plane, may be a key or code an answer issued: an id-grade run, or a shorter or all-digit one
 * (an access code, a one-time code), however it is grouped (`482 139`, `482/139`). A plain name (`qa-reviewer`), a flag,
 * an IP address and a rooted path of short segments (`/admin/v2`) are none.
 */
function mayBeIssued(value: string): boolean {
  const isCode = (run: string): boolean =>
    run.length >= MIN_ISSUED_CODE_CHARS && [...run].some(isDigit)
  const segments = value.trim().startsWith('/') ? value.split('/') : [value]
  return segments.some(segment => {
    const runs = segment.split(NON_ID_CHARS).filter(run => !isIpv4(run))
    return isCode(runs.join('')) || runs.some(isValidBaselineObjectId)
  })
}

/**
 * A cut answer that may have issued a value the probe adds, or the exchange that already carried one: neither denied,
 * nor provably after the probe, nor the probe's own request again. Any doubt (unordered, as every prior-run exchange
 * is, or a body with no single reading) keeps the exchange as a source.
 */
function ownCredentialMiss(
  p: FactEvidenceProjection,
  control: ArmEntry,
  probe: ArmEntry,
  ledger: readonly ArmEntry[],
  prior: readonly RunEntry[],
): Miss | null {
  if (probe.arm.fact.actorPersona?.startsWith('cap:'))
    return no(
      'auth_bypass_own_credential',
      'the probe rides a derived capability credential, so the boundary was crossed where that credential was minted',
      'derived_credential_requires_composite',
    )
  const [sent, base] = [requestValues(probe), requestValues(control)]
  if (!sent.whole || !base.whole)
    return no('auth_bypass_request_unread', "an arm's request body has no whole reading")
  const addedValues = [...sent.values].filter(v => !base.values.has(v)).flatMap(leafReadings)
  const issuable = [...addedValues, ...addedHeaderValues(control, probe)].some(mayBeIssued)
  const added = addedValues.filter(carriesIdGradeRun)
  if (added.length === 0 && !issuable) return null
  const own = probe.exchangeId
  const afterProbe = (e: ArmEntry): boolean => {
    const arms = { probe: own, other: e.exchangeId }
    return evaluateObligationTree(PROBE_FIRST, p.view, { arms, groups: {} }).ok
  }
  // The whole round sits on the target origin (`citedOriginGap`), so every earlier answer in it is the target's.
  const cut = issuable
    ? ledger.find(e => e.exchangeId !== own && mayHideIssuedValue(e) && !afterProbe(e))
    : undefined
  if (cut !== undefined)
    return no(
      'auth_bypass_ledger_unsealed',
      `the served body of "${cut.exchangeId}" has no whole reading and may have issued the value the probe adds`,
    )
  const inRound = ledger.filter(
    e => e.exchangeId !== own && e.exchangeId !== control.exchangeId && !afterProbe(e),
  )
  for (const e of [...prior, ...inRound]) {
    if (e.origin !== undefined && e.origin !== probe.origin) continue
    if (outcomeIsAuthDenial(foldTranscriptEntryOutcome(e)) || authBypassDenies(e, probe)) continue
    const replay =
      e.step.method.toUpperCase() === probe.step.method.toUpperCase() &&
      e.step.pathAndQuery === probe.step.pathAndQuery &&
      e.sentText === probe.sentText &&
      bindEvidence([entryOperationRequirement(probe, e)]).bound
    if (replay) continue
    // The raw text too: a repeated-key or lossy body has no leaves, and an embedded document is one opaque leaf.
    const raw = `${e.step.pathAndQuery ?? ''}\n${e.sentText ?? ''}\n${e.carrierText ?? ''}`
    const seen = new Set(
      [...requestValues(e).values, ...raw.split(NON_NUMERAL_CHARS)].flatMap(leafReadings),
    )
    if (added.some(v => seen.has(v) || raw.includes(v)))
      return no(
        'auth_bypass_own_credential',
        `the probe re-sends a value exchange "${e.exchangeId}" already sent (the prober's own credential)`,
      )
  }
  return null
}

// ---- Guard 4: the served body is whole, and holds data beyond its envelope. ----

/** An HTML document (a doctype or a root element), never a fragment of served data. */
const isHtmlDocument = (text: string): boolean =>
  text.toLowerCase().startsWith('<!doctype html') || htmlTokens(text).some(t => t.name === 'html')

/** One bare word of letters: a state such as a health probe answers, never a value. */
const isBareWord = (v: DataLeaf['value']): boolean =>
  typeof v === 'boolean' ||
  (typeof v === 'string' && [...v].every(ch => ch.toLowerCase() !== ch.toUpperCase()))

/** One unbroken word, such as an id, a reference or a flag. */
const isToken = (v: DataLeaf['value']): boolean =>
  typeof v === 'boolean' || (typeof v === 'string' && !v.trim().includes(' '))

/**
 * What an envelope slot other than `data` says about the answer: its text, and every member nested under it (a refusal
 * re-rendered as `{ message: { title, text } }`). The nested members' own names never make that text data.
 */
function isEnvelopeProse(key: string, value: unknown): boolean {
  const slot = ENVELOPE_SLOT_FOLD.get(key.toLowerCase())
  if (slot === undefined || slot === 'data') return false
  return typeof value === 'string' ? !isToken(value) : typeof value === 'object' && value !== null
}

interface DataLeaf {
  readonly key: string
  readonly value: string | number | boolean
}

/**
 * A whole RFC 3339 instant (`T` or a space between date and time) or time of day (`10:20:30`), each with or without an
 * offset, or a whole RFC 9110 HTTP date.
 */
const isClockText = (text: string): boolean =>
  [text.replace(' ', 'T'), `1970-01-01T${text}`]
    .flatMap(t => [t, `${t}Z`])
    .some(t => rfc3339Parts(t).every(part => part.kind === 'rfc3339')) ||
  new Date(Date.parse(text)).toUTCString() === text

/**
 * The server's own clock: a whole clock text under any name, or a reading (a number, a digit-led, spaced or
 * colon-spelled text) under a volatile name (`time`, `date`, `uptime`). A word there (`login: "octo-cat"`) is data, and
 * so is a lone calendar date under any other name (a birth date).
 */
function isClockReading({ key, value }: DataLeaf): boolean {
  if (typeof value === 'boolean') return false
  if (typeof value === 'string') {
    const text = value.trim()
    if (isClockText(text)) return true
    const digitLed = text.charAt(0) >= '0' && text.charAt(0) <= '9'
    if (isToken(text) && !digitLed && !text.includes(':')) return false
  }
  return isVolatileStateKey(key)
}

/** An address names a person (the caller's own is no data leaf: {@link isCallerEcho}). */
const isAddress = ({ value }: DataLeaf): boolean =>
  typeof value === 'string' && value.includes('@') && !value.includes('/')

const foldEcho = (v: DataLeaf['value']): string =>
  String(v).trim().toLowerCase().replaceAll('%40', '@')

/** Every header, cookie, query and body value the probe sent, in the {@link foldEcho} spelling. */
function sentByProbe(probe: ArmEntry): readonly string[] {
  const headers = Object.entries(probe.arm.fact.requestHeaders)
  const cookies = headers
    .filter(([k]) => k.trim().toLowerCase() === 'cookie')
    .flatMap(([, v]) => differentialCookiePairs(undefined, v).map(([, pair]) => pair))
  return [...headers.map(([, v]) => v), ...cookies, ...requestValues(probe).values].map(foldEcho)
}

/** The served value repeats one the caller sent, or an address inside one: it discloses nothing. */
function isCallerEcho(value: DataLeaf['value'], sentValues: readonly string[]): boolean {
  const text = foldEcho(value)
  return sentValues.some(s => s === text || (text.includes('@') && s.includes(text)))
}

/** The leaf names an object (`id`, `job_id`, `exportId`) and says nothing about it. */
const isIdentifier = ({ key }: DataLeaf): boolean => isIdentifierKey(key)

/** An identified record of a served collection; `stated` once it, or a listed object around it, carries a state. */
type RecordKind = 'plain' | 'stated'

/** The envelope slots that may describe a record; every other one (`status`, `code`, `message`, ...) states how it does. */
// @syntactic-regex: wire-grammar RFC 9457 §3.1 — the descriptive members of the registered envelope grammar
const DESCRIBING_SLOTS: ReadonlySet<string> = new Set([
  'title',
  'detail',
  'details',
  'reason',
  'path',
])

/** The slot is a field of the record its object is (`undefined`: none). Beside a state, only the title still names it. */
function isRecordField(record: RecordKind | undefined, key: string): boolean {
  const slot = ENVELOPE_SLOT_FOLD.get(key.toLowerCase())
  if (record === undefined || slot === undefined || !DESCRIBING_SLOTS.has(slot)) return false
  return record === 'plain' || slot === 'title'
}

/** A flag, or words of letters however they are joined (`queued`, `in_progress`, `in-progress`). */
const isStateWord = (v: DataLeaf['value']): boolean =>
  isBareWord(typeof v === 'string' ? v.replaceAll('_', '').replaceAll('-', '') : v)

/** The member states how its object is doing: a filled scalar in a slot that describes nothing, or one state word. */
function isStateScalar([key, value]: readonly [string, unknown]): boolean {
  if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean')
    return false
  if (String(value).trim() === '' || isIdentifierKey(key)) return false
  const slot = ENVELOPE_SLOT_FOLD.get(key.toLowerCase())
  return (slot !== undefined && !DESCRIBING_SLOTS.has(slot)) || isStateWord(value)
}

/** A filled object or list in a slot that describes nothing states it at any depth (`status: { phase: { name } }`). */
function isStateObject([key, value]: readonly [string, unknown]): boolean {
  const slot = ENVELOPE_SLOT_FOLD.get(key.toLowerCase())
  if (slot === undefined || slot === 'data' || DESCRIBING_SLOTS.has(slot)) return false
  return typeof value === 'object' && value !== null && Object.keys(value).length > 0
}

/** {@link isStateScalar}, on the object itself or one object down (`run: { state: "queued" }`), or a state object. */
const isStateMember = (entry: readonly [string, unknown]): boolean =>
  isStateScalar(entry) ||
  isStateObject(entry) ||
  (typeof entry[1] === 'object' &&
    entry[1] !== null &&
    !Array.isArray(entry[1]) &&
    Object.entries(entry[1]).some(isStateScalar))

/** The object names itself by an identifier more specific than one bare word (`id: "postgres"` names a dependency). */
const identifiesItself = (o: object): boolean =>
  Object.entries(o).some(
    ([key, value]) =>
      isIdentifierKey(key) &&
      (typeof value === 'number' ||
        (typeof value === 'string' && value.trim() !== '' && !isBareWord(value))),
  )

interface DataReading {
  readonly leaves: readonly DataLeaf[]
  /** Every record met: an envelope slot name may be a field there ({@link isRecordField}). */
  readonly records: ReadonlyMap<unknown, RecordKind>
}

/**
 * Every filled leaf that is data the caller did not send. An envelope slot name is a field only where
 * {@link isRecordField} says so, and there only when it holds text of more than one word (a word or a link describes no
 * one) or nested members. Any other slot text acknowledges a job or notes a check, in a list as on the root or one
 * wrapped object (`{ data: { id, message } }`), so nothing nested under it is walked. Volatile metadata, clocks and
 * nested error envelopes (never walked) are no data at any depth.
 */
function dataLeaves(json: unknown, sentValues: readonly string[]): BoundedJsonResult<DataReading> {
  const out: DataLeaf[] = []
  const records = new Map<unknown, RecordKind>()
  // The objects around the current leaf, and the members that hold one object directly rather than through a list.
  const open: {
    readonly listed: boolean
    readonly stated: boolean
    readonly record: RecordKind | undefined
  }[] = []
  const wrapped = new Set<unknown>([json])
  const isField = (key: string): boolean => isRecordField(open.at(-1)?.record, key)
  const isEnvelopeSlot = ({ key, value }: DataLeaf): boolean =>
    ENVELOPE_SLOT_FOLD.has(key.toLowerCase()) &&
    !(isField(key) && typeof value === 'string' && !isToken(value))
  const walk = walkJsonBounded(
    json,
    leafVisitor(
      (value, key) => {
        const leaf = { key, value }
        if (key === '' || String(value).trim() === '' || isVolatileMetadataLeaf(key)) return
        if (isEnvelopeSlot(leaf) || isClockReading(leaf) || isCallerEcho(value, sentValues)) return
        out.push(leaf)
      },
      {
        skipObject: o => {
          if (o !== json && classifyErrorEnvelope(o) !== null) return true
          const listed = open.at(-1)?.listed === true || !wrapped.has(o)
          const stated =
            listed && (open.at(-1)?.stated === true || Object.entries(o).some(isStateMember))
          const kind = stated ? 'stated' : 'plain'
          const record = listed && identifiesItself(o) ? kind : undefined
          if (record !== undefined) records.set(o, record)
          open.push({ listed, stated, record })
          return false
        },
        onObjectEnd: () => void open.pop(),
        onEntry: (key, v) => {
          if (v === null || typeof v !== 'object') return 'descend'
          if (!Array.isArray(v)) wrapped.add(v)
          const prose = isEnvelopeProse(key, v) && !isField(key)
          return prose || classifyErrorEnvelope({ [key]: v }) !== null ? 'skip' : 'descend'
        },
      },
    ),
  )
  if (walk.kind === 'complete') return { kind: 'ok', value: { leaves: out, records } }
  // The unread rest may be the job or handle an id list belongs to, so only a leaf that names nothing is conclusive.
  const conclusive = out.filter(l => !isIdentifier(l) && !isToken(l.value))
  return conclusive.length > 0
    ? { kind: 'ok', value: { leaves: conclusive, records } }
    : { kind: 'exhausted', reason: walk.ceiling }
}

/**
 * The shared job / handle scan reads the body as an acknowledgement, a link or a token, as served or without what
 * {@link dataLeaves} sets aside: envelope prose, a sentence under `data` (alone or listed), a clock reading and a sentence
 * the caller sent. Any of them is substance to the scan, so `{ next: "/login", message: "Please sign in" }` hid its stub.
 * A field of a served record is data in both readings.
 */
function acknowledgesOnly(
  probe: ArmEntry,
  json: unknown,
  records: DataReading['records'],
  sentValues: readonly string[],
): boolean {
  if (isEntryStub(probe)) return true
  const isSetAside = (key: string, value: unknown, isField: boolean): boolean => {
    if (typeof value === 'number') return isClockReading({ key, value })
    if (typeof value !== 'string' || isToken(value)) return !isField && isEnvelopeProse(key, value)
    const isSlot = !isField && ENVELOPE_SLOT_FOLD.has(key.toLowerCase())
    if (isSlot || isVolatileMetadataLeaf(key)) return true
    return isClockReading({ key, value }) || isCallerEcho(value, sentValues)
  }
  const { json: _served, ...step } = probe.step
  const body = JSON.stringify(json, function (this: unknown, key: string, v: unknown) {
    const isField = isRecordField(records.get(this), key)
    if (isSetAside(key, v, isField)) return undefined
    return Array.isArray(v)
      ? v.filter(x => typeof x === 'object' || !isSetAside(key, x, isField))
      : v
  })
  return isEntryStub({ ...probe, step: { ...step, body } })
}

function documentMiss(probe: ArmEntry, json: unknown): Miss | null {
  const sentValues = sentByProbe(probe)
  const reading = dataLeaves(json, sentValues)
  if (reading.kind === 'exhausted')
    return no(
      'auth_bypass_body_unread',
      `the served JSON passed the walk ceiling (${reading.reason})`,
    )
  const { leaves: unsent, records } = reading.value
  if (unsent.every(l => isBareWord(l.value)))
    return no(
      'auth_bypass_no_private_data',
      'the served JSON holds only envelope, clock and status members, or values the probe sent',
    )
  if (isEmptyPage(json, unsent))
    return no('auth_bypass_no_private_data', 'the served JSON is an empty page and its counters')
  // Beside a handle, one bare word is the state of the object it names (`{ job_id, state: "created" }`).
  const described = unsent.filter(l => !isIdentifier(l))
  const [only] = described
  const stateOnly = only !== undefined && described.length === 1 && isBareWord(only.value)
  return only === undefined ||
    stateOnly ||
    (!described.some(isAddress) && acknowledgesOnly(probe, json, records, sentValues))
    ? no(
        'auth_bypass_handle_stub',
        'the served JSON only acknowledges a job or hands out a handle, never the object it names',
      )
    : null
}

function substanceMiss(control: ArmEntry, probe: ArmEntry): Miss | null {
  const unread = no(
    'auth_bypass_body_unread',
    'the served body has no single whole reading (cut, repeated key, malformed or guarded JSON)',
  )
  if (probe.servedText === null) return unread
  const text = probe.servedText.trim()
  if (text.length < 12)
    return no('auth_bypass_body_trivial', 'the served body is empty or trivially short')
  if (text === (control.servedText ?? '').trim())
    return no('auth_bypass_body_matches_denial', "the served body is the denied control's own body")
  if (probe.arm.fact.isJobStub)
    return no('auth_bypass_handle_stub', 'the served body only acknowledges a queued job')
  const reading = readStepJson(probe.step)
  switch (reading.kind) {
    case 'unread':
      return unread
    case 'parsed':
      return documentMiss(probe, reading.value)
    case 'absent': {
      const wire = parseWireJsonText(text)
      if (carriesBrokerCutMark(probe.step.responseHeaders)) return unread
      if (wire.kind !== 'invalid_or_truncated' || wire.reason !== 'malformed') return unread
      if (isHtmlDocument(text))
        return no('auth_bypass_html_document', 'the served body is an HTML document, not data')
      return text.length < 24
        ? no('auth_bypass_body_trivial', 'the served text is trivially short')
        : null
    }
    default:
      return assertNever(reading)
  }
}

/** Settles the round's `auth_bypass` differential: the first control / probe pair every guard passes, else the last miss. */
export function adaptAuthBypass(
  { controls, probes, targetOrigin, priorRun }: AuthBypassCausalInput,
  p: FactEvidenceProjection,
): AuthBypassCausalVerdict {
  if (controls.length === 0 || probes.length === 0)
    return no('auth_bypass_arms_missing', 'the proof needs one denied control and one served probe')
  if (![...controls, ...probes].every(p.owns))
    return no('auth_bypass_arm_foreign', 'an arm was not minted by this projection')
  const ledger: ArmEntry[] = []
  const probeIds = new Set(probes.map(a => a.fact.exchangeId))
  const controlIds = new Set(controls.map(a => a.fact.exchangeId))
  for (const fact of p.facts) {
    const arm = p.arm(fact)
    if (arm === null)
      return no('auth_bypass_ledger_unsealed', `exchange "${fact.exchangeId}" did not seal`)
    const id = fact.exchangeId
    const role = controlIds.has(id) ? 'control' : probeIds.has(id) ? 'probe' : 'setup'
    const entry = entryOf(p, arm, role)
    if (entry.sentText === null)
      return no('auth_bypass_request_unread', `the request body of "${id}" has no whole reading`)
    ledger.push(entry)
  }
  const offTarget = citedOriginGap(normalizeExchangeOrigin, targetOrigin, ledger, [])
  if (offTarget !== null) return no('auth_bypass_arm_foreign', offTarget)
  const prior = priorRun.map((e): RunEntry => ({ ...e, sentText: stepRequestBody(e) }))
  const run: readonly RunEntry[] = [...prior, ...ledger]
  const served = ledger.filter(
    e => probeIds.has(e.exchangeId) && outcomeIsOk(foldTranscriptEntryOutcome(e)),
  )
  if (served.length === 0) return no('auth_bypass_probe_not_served', 'no probe was served a 2xx')
  let miss = no(
    'auth_bypass_control_not_denied',
    'no control was denied (401, 403 or an anonymous login redirect) for a served probe',
  )
  for (const probe of served) {
    for (const control of ledger) {
      if (!controlIds.has(control.exchangeId) || !authBypassDenies(control, probe)) continue
      const differential = differentialOf(control, probe)
      const pairMiss =
        controlMiss(control, probe, run) ??
        (differential === null
          ? no('auth_bypass_differential_missing', 'the probe adds nothing readable to the control')
          : (principalMiss(control, probe, differential) ??
            ownCredentialMiss(p, control, probe, ledger, prior) ??
            substanceMiss(control, probe)))
      if (pairMiss === null && differential !== null)
        return Object.freeze({
          confirmed: true,
          controlExchangeId: control.exchangeId,
          probeExchangeId: probe.exchangeId,
          differential,
        })
      if (pairMiss !== null) miss = pairMiss
    }
  }
  return miss
}

/** One round by host exchange id: every recorded exchange, and the ids of its declared controls and probes. */
export interface AuthBypassRound extends AuthBypassScope {
  readonly ledger: readonly RawFactExchangeInput[]
  readonly controls: readonly string[]
  readonly probes: readonly string[]
}

/** Seals the round's whole ledger into one projection, resolves its arms there and settles them. */
export function settleAuthBypassLedger(round: AuthBypassRound): AuthBypassCausalVerdict {
  const sealed = sealLedger(round.ledger)
  if (sealed === null)
    return no(
      'auth_bypass_ledger_unsealed',
      'a round exchange repeats a header name or has no order',
    )
  const armsOf = (ids: readonly string[]): readonly CustodyArm[] =>
    ids.flatMap(id => sealed.arms.get(id) ?? [])
  const [controls, probes] = [armsOf(round.controls), armsOf(round.probes)]
  return controls.length === round.controls.length && probes.length === round.probes.length
    ? adaptAuthBypass(
        { controls, probes, targetOrigin: round.targetOrigin, priorRun: round.priorRun },
        sealed.p,
      )
    : no('auth_bypass_arms_missing', 'a declared arm is not in the round ledger')
}

function assertNever(x: never): never {
  throw new TypeError(`unknown auth_bypass body reading ${JSON.stringify(x)}`)
}
