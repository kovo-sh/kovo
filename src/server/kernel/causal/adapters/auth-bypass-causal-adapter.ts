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
 *     beside an earlier answer cut on the wire, a value it adds anywhere may be a key or code that answer issued, and
 *     beside an earlier upload the host only hashed, an id-grade query / body value may be a code that upload set.
 *  4. One policy: no write the target may have carried out lies between the denied control and the probe. It may have
 *     opened the operation to everyone, and then the added value explains nothing. The whole run is scanned for one; a
 *     write the host attests on another state universe than both arms' one never reached the policy they met.
 *  5. Content: the served body has one whole host reading, and a wire fact of the round shows whose data or state the
 *     probe reached (`auth-bypass-content-witness.ts`). No body shape confirms by itself: a crossed gate without that
 *     fact is `auth_bypass_content_unproven`, an open premise for policy review.
 *
 * The adapter alone decides the class, so it also owns the round's scope: every exchange sits on the target origin, no
 * bare anonymous caller reaches the operation, and the probe rides no derived `cap:` credential.
 *
 * Every arm, and the round ledger the guards scan, is the projection's: a fact the seal refused, or a body it cannot
 * read whole, rejects the proof, so missing evidence never reads as absence. The rest of the run (`priorRun`) is sealed
 * beside it on the one host order and only ever rejects: a key issued or sent, an open read served, a grant accepted
 * between the arms, or a public page nobody could read.
 */
import { carriesBrokerCutMark } from '../../../core/http/stream-horizon.ts'
import { htmlTokens } from '../../../core/http/html-wire-codec.ts'
import { isNonTransportRequestHeader } from '../../../core/http/rfc-transport-headers.ts'
import { creditReading, parseWireJsonText } from '../../../core/json/wire-json.ts'
import type { WireCredentialProvenance } from '../../../core/ports/kernel-host-ports.ts'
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
import type { MintedCanaryInput, RawFactExchangeInput } from '../../fact-graph/types.ts'
import type { ImpactStep } from '../../ir/oracle-invariants-types.ts'
import { evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import type { KernelHandleUniverse } from '../../primitives/obligation-types.ts'
import { decodeUrlencodedPlane, type DecodedPair } from '../../support/decoded-request-plane.ts'
import { bindEvidence, entryOperationRequirement } from '../../support/evidence-binding.ts'
import { readStepJson } from '../../support/json-leaves.ts'
import { normalizeExchangeOrigin } from '../../support/origin-and-body-primitives.ts'
import { citedOriginGap } from '../../support/proof-receipt-origin-binding.ts'
import {
  foldStatus,
  foldTranscriptEntryOutcome,
  outcomeIsAuthDenial,
  outcomeIsClientRejection,
  outcomeIsOk,
  outcomeIsRedirect,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../../support/value-provenance.ts'
import { sealedBodyText } from '../../wire-leaves.ts'
import {
  isReplay,
  isWrite,
  requestValues,
  servedContentWitness,
  stateDeltaWitness,
  type ArmEntry,
  type ContentRound,
  type RunEntry,
} from './auth-bypass-content-witness.ts'
import { mergeRunLedger, sealLedger } from './authz-causal-bridge.ts'

/** What the round is judged against, beside its own sealed ledger. */
interface AuthBypassScope {
  /** The origin every round exchange must sit on. */
  readonly targetOrigin: string
  /** The host's canary mints of the round, each bound to the exchange that first carried it (`[]`: none attested). */
  readonly canaries: readonly MintedCanaryInput[]
  /**
   * The answer text the host kept of an exchange outside the round, by id, whole or cut (`null`: it kept no text, as of a
   * binary body). The seal shows no cut text, so the reject-only scans search it here: a key in it was issued. An unread
   * answer without an entry may have issued any value the probe adds.
   */
  readonly keptAnswers: ReadonlyMap<string, string | null>
  /**
   * The request body text the host recorded of an exchange outside the round, by id. The seal shows no text of a body with
   * a part the host only hashed (a file upload), so the reject-only scans search it here: a value in it was sent, and one
   * absent from it may still sit in the hashed part. Such an exchange without an entry shows nothing: the run is unsealed.
   */
  readonly keptRequests: ReadonlyMap<string, string>
  /**
   * The state universe the host attests each exchange reached, by id: the live target or one lab fork. An exchange
   * without an entry is `unattested`: it may have touched any universe, so it is set aside from none.
   */
  readonly universes: ReadonlyMap<string, KernelHandleUniverse>
}

export interface AuthBypassCausalInput extends AuthBypassScope {
  /** The round's own exchanges; every other fact of the projection is the rest of the run, which only rejects. */
  readonly roundIds: ReadonlySet<string>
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
  | 'auth_bypass_body_unread'
  | 'auth_bypass_html_document'
  | 'auth_bypass_content_unproven'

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
  // An answer the host kept no body of is unread, unlike an empty one (`''`, a `204`, a `HEAD`).
  const served = p.view.rawBodyText(arm.ref, 'response')
  const servedText = 'kind' in served ? null : p.view.read(served)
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

/**
 * An exchange outside the round, which only rejects: the text the host kept of a cut answer still shows what it issued,
 * and a value it sent in a header, or beside a part the host only hashed, was sent all the same. `servedText` and
 * `sentText` stay `null`, so the cut page and the upload are still unread. `null`: nothing shows what it sent.
 */
function priorEntryOf(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  { keptAnswers, keptRequests }: Pick<AuthBypassScope, 'keptAnswers' | 'keptRequests'>,
): ArmEntry | null {
  const entry = entryOf(p, arm, 'setup')
  const sent = entry.sentText === null ? keptRequests.get(entry.exchangeId) : ''
  if (sent === undefined) return null
  const kept = entry.servedText === null ? (keptAnswers.get(entry.exchangeId) ?? null) : null
  return {
    ...entry,
    carrierText: `${JSON.stringify(entry.step.requestHeaders)}\n${sent}`,
    ...(kept === null ? {} : { step: { ...entry.step, body: kept } }),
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
  e.step.arm === 'probe' &&
  e.exchangeId !== probe.exchangeId &&
  probe.step.actor.handle === null &&
  !Object.keys(probe.step.requestHeaders ?? {}).some(k => k.trim().toLowerCase() === 'cookie') &&
  sameOperation(control, e)

const isDeniedFor = (probe: ArmEntry, e: RunEntry): boolean =>
  outcomeIsAuthDenial(foldTranscriptEntryOutcome(e)) || authBypassDenies(e, probe)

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
  // A surface any bare anonymous caller of the run already reached is public: its denied control gates nothing. A replay
  // of a request the query or body of which carries the bypass is the probe again, never a bare caller.
  const isBypassReplay = (e: RunEntry): boolean => isReplay(probe, e) && !isReplay(control, probe)
  const steps = run
    .filter(e => !ablationJudged(control, probe, e) && !isBypassReplay(e))
    .map(e => e.step)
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
        `an authenticated or forbidden control and a changed ${differential} field, or a non-credential header under ` +
          'the unchanged principal, is an authorization or ordinary request difference',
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

/** Every query and body value the probe sends and the control does not. */
function addedValues(control: ArmEntry, probe: ArmEntry): readonly string[] {
  const base = requestValues(control).values
  return [...requestValues(probe).values].filter(v => !base.has(v))
}

const FIRST = need({ kind: 'before', a: 'first', b: 'then' }, 'not_before')
/** The host order proves `first` was answered before `then` was sent (`false` on any doubt). */
const isBefore = (p: FactEvidenceProjection, first: ArmEntry, then: ArmEntry): boolean =>
  evaluateObligationTree(FIRST, p.view, {
    arms: { first: first.exchangeId, then: then.exchangeId },
    groups: {},
  }).ok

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
 * nor provably after the probe, nor the probe's own request again. Any doubt (unordered, or a body with no single
 * reading) keeps the exchange as a source, as does its place outside the round.
 */
function ownCredentialMiss(
  p: FactEvidenceProjection,
  control: ArmEntry,
  probe: ArmEntry,
  ledger: readonly ArmEntry[],
  prior: readonly ArmEntry[],
  keptAnswers: AuthBypassScope['keptAnswers'],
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
  const spelled = addedValues(control, probe).flatMap(leafReadings)
  const issuable = [...spelled, ...addedHeaderValues(control, probe)].some(mayBeIssued)
  const added = spelled.filter(carriesIdGradeRun)
  if (added.length === 0 && !issuable) return null
  const own = probe.exchangeId
  const afterProbe = (e: ArmEntry): boolean => isBefore(p, probe, e)
  // The whole round sits on the target origin (`citedOriginGap`), so every earlier answer in it is the target's.
  const isUnsearched = (e: ArmEntry): boolean =>
    p.view.envelope(e.arm.ref).kind !== 'absent' && !keptAnswers.has(e.exchangeId)
  const unread = [
    ...ledger.filter(e => e.exchangeId !== own),
    ...prior.filter(e => e.origin === probe.origin && isUnsearched(e)),
  ]
  const cut = issuable ? unread.find(e => mayHideIssuedValue(e) && !afterProbe(e)) : undefined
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
    if (isDeniedFor(probe, e)) continue
    if (isReplay(probe, e)) continue
    // The raw text too: a repeated-key or lossy body has no leaves, and an embedded document is one opaque leaf.
    const raw = `${e.step.pathAndQuery ?? ''}\n${e.sentText ?? ''}\n${e.carrierText ?? ''}`
    const seen = new Set(
      [...requestValues(e).values, ...raw.split(NON_NUMERAL_CHARS)].flatMap(leafReadings),
    )
    if (added.some(v => seen.has(v) || raw.includes(v)))
      return no(
        'auth_bypass_own_credential',
        `the probe re-sends a value exchange "${e.exchangeId}" already sent on another operation (the prober's ` +
          'own credential)',
      )
  }
  // The recorded text of an unread request shows its text fields alone: a part the host only hashed may hold the value.
  const hashed = prior.find(
    e =>
      e.sentText === null && e.origin === probe.origin && !isDeniedFor(probe, e) && !afterProbe(e),
  )
  return added.length > 0 && hashed !== undefined
    ? no(
        'auth_bypass_ledger_unsealed',
        `the request body of "${hashed.exchangeId}" has no whole reading and may have sent the value the probe adds`,
      )
    : null
}

// ---- Guard 4: the control and the probe met one access policy. ----

/**
 * The target may have carried out a write: the hop is no decoded read, and its wire status does not refuse it. An error
 * inside a `2xx` envelope never clears it: a batch or a multi-field mutation states one beside a write that landed.
 */
function mayHaveWritten(p: FactEvidenceProjection, probe: ArmEntry, e: ArmEntry): boolean {
  const op = p.view.decodedOperation(e.arm.ref)
  if (op.ok && op.value.isReadOperation) return false
  return !outcomeIsClientRejection(foldStatus(e.step.status)) && !authBypassDenies(e, probe)
}

/** Two host-attested universes are one (`same`) or two (`other`); `unknown`: either may be any. */
function universeRelation(
  a: KernelHandleUniverse,
  b: KernelHandleUniverse,
): 'same' | 'other' | 'unknown' {
  const isAttested = (u: KernelHandleUniverse): boolean =>
    u.kind === 'canonical' || (u.kind === 'fork' && u.forkId !== '')
  if (!isAttested(a) || !isAttested(b)) return 'unknown'
  if (a.kind === 'fork' && b.kind === 'fork') return a.forkId === b.forkId ? 'same' : 'other'
  return a.kind === b.kind ? 'same' : 'other'
}

/**
 * Both arms met the policy of one attested universe and the hop reached another. Universes are isolated copies, so the
 * hop changed no policy the arms met. Arms of two universes, or any unattested exchange, isolate nothing.
 */
function isOnOtherUniverse(
  universes: AuthBypassScope['universes'],
  control: ArmEntry,
  probe: ArmEntry,
  e: ArmEntry,
): boolean {
  const at = (x: ArmEntry): KernelHandleUniverse =>
    universes.get(x.exchangeId) ?? { kind: 'unattested' }
  return (
    universeRelation(at(control), at(probe)) === 'same' &&
    universeRelation(at(control), at(e)) === 'other'
  )
}

/**
 * A write between the two arms, whoever sent it, in whichever round and whatever it names: an owner's settings change or
 * a share opens the operation as well as any bypass does. A hop the host order does not place before both arms or after
 * both counts; one on another state universe than theirs does not.
 */
function interveningWriteMiss(
  p: FactEvidenceProjection,
  control: ArmEntry,
  probe: ArmEntry,
  run: readonly ArmEntry[],
  universes: AuthBypassScope['universes'],
): Miss | null {
  const arms = [control, probe]
  const write = run.find(
    e =>
      !arms.includes(e) &&
      e.origin === probe.origin &&
      !isOnOtherUniverse(universes, control, probe, e) &&
      mayHaveWritten(p, probe, e) &&
      !arms.every(arm => isBefore(p, e, arm)) &&
      !arms.every(arm => isBefore(p, arm, e)),
  )
  return write === undefined
    ? null
    : no(
        'auth_bypass_control_illegitimate',
        `the write "${write.exchangeId}" between the denied control and the probe may have opened the operation; send ` +
          'the control again after it, right before the probe',
      )
}

// ---- Guard 5: the served body is whole, and a wire fact shows whose data it holds. ----

/** An HTML document (a doctype or a root element), never a fragment of served data. */
const isHtmlDocument = (text: string): boolean =>
  text.toLowerCase().startsWith('<!doctype html') || htmlTokens(text).some(t => t.name === 'html')

/** The served body is no evidence at all: unread, trivial, the denial's own, or an HTML document. */
function bodyMiss(control: ArmEntry, probe: ArmEntry): Miss | null {
  const unread = no(
    'auth_bypass_body_unread',
    'the served body has no single host reading (cut envelope or a JSON text the host left unread: a repeated key, ' +
      'malformed or guarded JSON)',
  )
  if (probe.servedText === null) return unread
  const text = probe.servedText.trim()
  if (text.length < 12)
    return no('auth_bypass_body_trivial', 'the served body is empty or trivially short')
  if (text === (control.servedText ?? '').trim())
    return no('auth_bypass_body_matches_denial', "the served body is the denied control's own body")
  const reading = readStepJson(probe.step)
  switch (reading.kind) {
    case 'unread':
      return unread
    case 'parsed':
      return null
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

/**
 * The pair crossed the gate; only a wire fact shows that it reached protected data or state. A write is judged on its
 * readback before its own answer, which may say no more than `{"ok":true}`: a bare acknowledgement of a write leaves the
 * premise open, where a bare answer to a read shows that nothing was reached.
 */
function contentMiss(control: ArmEntry, round: ContentRound): Miss | null {
  if (stateDeltaWitness(round) !== 'none') return null
  const miss = bodyMiss(control, round.probe)
  const isBareWriteAck =
    miss?.rejectedBy === 'auth_bypass_body_trivial' && isWrite(round.p, round.probe)
  if (miss !== null && !isBareWriteAck) return miss
  return miss === null && servedContentWitness(round) !== 'none'
    ? null
    : no(
        'auth_bypass_content_unproven',
        'no host canary, owner-seeded value of an authenticated read, or readback change shows what the probe reached',
      )
}

/** Settles the round's `auth_bypass` differential: the first control / probe pair every guard passes, else the last miss. */
export function adaptAuthBypass(
  input: AuthBypassCausalInput,
  p: FactEvidenceProjection,
): AuthBypassCausalVerdict {
  const { controls, probes, targetOrigin, roundIds, canaries, keptAnswers, universes } = input
  if (controls.length === 0 || probes.length === 0)
    return no('auth_bypass_arms_missing', 'the proof needs one denied control and one served probe')
  if (![...controls, ...probes].every(p.owns))
    return no('auth_bypass_arm_foreign', 'an arm was not minted by this projection')
  if (![...controls, ...probes].every(a => roundIds.has(a.fact.exchangeId)))
    return no('auth_bypass_arms_missing', 'a declared arm is not in the round ledger')
  const ledger: ArmEntry[] = []
  const prior: ArmEntry[] = []
  const probeIds = new Set(probes.map(a => a.fact.exchangeId))
  const controlIds = new Set(controls.map(a => a.fact.exchangeId))
  for (const fact of p.facts) {
    const arm = p.arm(fact)
    if (arm === null)
      return no('auth_bypass_ledger_unsealed', `exchange "${fact.exchangeId}" did not seal`)
    const id = fact.exchangeId
    if (!roundIds.has(id)) {
      const entry = priorEntryOf(p, arm, input)
      if (entry === null)
        return no(
          'auth_bypass_ledger_unsealed',
          `the request body of "${id}" has no whole reading and no recorded text, so it may have sent any value`,
        )
      prior.push(entry)
      continue
    }
    const role = controlIds.has(id) ? 'control' : probeIds.has(id) ? 'probe' : 'setup'
    const entry = entryOf(p, arm, role)
    if (entry.sentText === null)
      return no('auth_bypass_request_unread', `the request body of "${id}" has no whole reading`)
    ledger.push(entry)
  }
  const offTarget = citedOriginGap(normalizeExchangeOrigin, targetOrigin, ledger, [])
  if (offTarget !== null) return no('auth_bypass_arm_foreign', offTarget)
  const run: readonly ArmEntry[] = [...prior, ...ledger]
  const served = ledger.filter(
    e => probeIds.has(e.exchangeId) && outcomeIsOk(foldTranscriptEntryOutcome(e)),
  )
  if (served.length === 0)
    return no(
      'auth_bypass_probe_not_served',
      'no probe exchange succeeded (2xx, no error or denial envelope)',
    )
  let miss = no(
    'auth_bypass_control_not_denied',
    'no 401 or 403 or anon path-leaving 3xx control on the target route for a served probe',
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
            ownCredentialMiss(p, control, probe, ledger, prior, keptAnswers) ??
            interveningWriteMiss(p, control, probe, run, universes) ??
            contentMiss(control, {
              ...{ p, probe, ledger, prior, canaries },
              isSameOperation: e => sameOperation(e, probe),
              isDenied: e => isDeniedFor(probe, e),
              added: [...addedHeaderValues(control, probe), ...addedValues(control, probe)],
            })))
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

/** The refusal of a run no single host order holds. */
export const UNSEALED_RUN: Miss = no(
  'auth_bypass_ledger_unsealed',
  'an exchange of the run repeats a header name, has no order or has an untrimmed request target',
)

/** One round by host exchange id: every recorded exchange, and the ids of its declared controls and probes. */
export interface AuthBypassRound extends AuthBypassScope {
  readonly ledger: readonly RawFactExchangeInput[]
  /**
   * Every other exchange of the run (`[]`: the round is the whole run), on the same host order as `ledger`: the two
   * lists share one `seq` axis and one axis of host stamps. Reject-only.
   */
  readonly priorRun: readonly RawFactExchangeInput[]
  readonly controls: readonly string[]
  readonly probes: readonly string[]
}

/** Seals the round and the rest of the run into one projection, resolves the round's arms there and settles them. */
export function settleAuthBypassLedger(round: AuthBypassRound): AuthBypassCausalVerdict {
  // The seal trims a request target, so two targets that differ in an outer space alone would read as one request.
  const merged = mergeRunLedger(round.priorRun, round.ledger)
  const isTrimmed = merged?.every(e => e.pathAndQuery === e.pathAndQuery?.trim())
  const sealed = merged !== null && isTrimmed ? sealLedger(merged) : null
  if (sealed === null) return UNSEALED_RUN
  const roundIds = new Set(round.ledger.map(e => e.exchangeId))
  const armsOf = (ids: readonly string[]): readonly CustodyArm[] =>
    ids.flatMap(id => sealed.arms.get(id) ?? [])
  const [controls, probes] = [armsOf(round.controls), armsOf(round.probes)]
  return controls.length === round.controls.length && probes.length === round.probes.length
    ? adaptAuthBypass({ ...round, roundIds, controls, probes }, sealed.p)
    : no('auth_bypass_arms_missing', 'a declared arm is not in the round ledger')
}

function assertNever(x: never): never {
  throw new TypeError(`unknown auth_bypass body reading ${JSON.stringify(x)}`)
}
