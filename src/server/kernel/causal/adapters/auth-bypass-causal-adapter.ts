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
 *  3. Own credential: an id-grade value the probe adds to its query / body, already sent on another exchange, is the
 *     prober's own; a code it adds that a write body, a header or an answer held before may be an access code or a forged
 *     identity (an open premise). Beside an earlier cut answer or a hashed upload, either may be one it showed or set.
 *  4. One policy: no write the target may have carried out lies between the denied control and the probe. It may have
 *     opened the operation to everyone, and then the added value explains nothing. The whole run is scanned for one; a
 *     write the host attests on another state universe than both arms' one never reached the policy they met.
 *  5. Content: the served body has one whole host reading, and a wire fact of the round shows whose data or state the
 *     probe reached (`auth-bypass-content-witness.ts`). No body shape confirms by itself: a crossed gate without that
 *     fact is `auth_bypass_content_unproven`, an open premise for policy review. A body that only mints a token is shown
 *     by another user's data in the gated read the token then opens (`auth-bypass-minted-reach.ts`).
 *
 * The adapter alone decides the class, so it also owns the round's scope: every exchange sits on the target origin, no
 * bare anonymous caller reaches the operation, and the probe rides no derived `cap:` credential.
 * Every arm, and the round ledger the guards scan, is the projection's: a fact the seal refused, or a body it cannot
 * read whole, rejects the proof, so missing evidence never reads as absence. The rest of the run (`priorRun`) is sealed
 * beside it on the one host order and only ever rejects: a key issued or sent, an open read served, a grant accepted
 * between the arms, or a public page nobody could read. A hop without a status (a dropped dial, a timeout) is sealed for
 * its request, its place and its bytes alone, is never an arm, and only rejects.
 */
import { creditReading, parseWireJsonText } from '../../../core/json/wire-json.ts'
import type { WireCredentialProvenance } from '../../../core/ports/kernel-host-ports.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../../../oracle-spec.ts'
import {
  assertLegitimateControl,
  authBypassControlPrincipal,
  authBypassDenies,
  isAnonymousPathLeavingRedirect,
  transcriptEntryToControlExchange,
  type SelfSabotageCause,
} from '../../../proof-kernel/control-legitimacy.ts'
import { normalizeRoutePath } from '../../../proof-kernel/control-route-template.ts'
import { evaluateMustBeNonPublicStage } from '../../../proof-kernel/publicness.ts'
import { bodyProbeAdditions } from '../../../proof-kernel/reflection.ts'
import type { MintedCanaryInput, RawFactExchangeInput } from '../../fact-graph/types.ts'
import type { ImpactStep } from '../../ir/oracle-invariants-types.ts'
import type { KernelHandleUniverse } from '../../primitives/obligation-types.ts'
import { decodeUrlencodedPlane, type DecodedPair } from '../../support/decoded-request-plane.ts'
import { bindEvidence, entryOperationRequirement } from '../../support/evidence-binding.ts'
import { hostStampsOf } from '../../support/non-public-wire-stage.ts'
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
import { sealedBodyText } from '../../wire-leaves.ts'
import {
  addedCarriers,
  addedCodes,
  carriesIdGradeRun,
  codeSource,
  isBefore,
  isReplay,
  isWrite,
  leafReadings,
  mayLandLate,
  mayShareOrigin,
  requestValues,
  resendsValue,
  servedContentWitness,
  stateDeltaWitness,
  unansweredHopOf,
  type ArmEntry,
  type ContentRound,
  type UniverseRelation,
  type RunEntry,
  type UnansweredHop,
} from './auth-bypass-content-witness.ts'
import {
  bodyGap,
  evaluateMintedCredentialReach,
  type AuthBypassMintedReachWitness,
  type BodyReject,
  type MintedReachReject,
  type MintedReachRound,
} from './auth-bypass-minted-reach.ts'
import { mergeRunLedger, sealLedger } from './authz-causal-bridge.ts'

/** What the round is judged against, beside its own sealed ledger. */
interface AuthBypassScope {
  /** The origin every round exchange must sit on. */
  readonly targetOrigin: string
  /** The host's canary mints of the round, each bound to the exchange that first carried it (`[]`: none attested). */
  readonly canaries: readonly MintedCanaryInput[]
  /**
   * The answer text the host kept of an exchange outside the round, by id, whole or cut (`null`: it kept no text, as of a
   * binary body). The seal shows no cut text, so the reject-only scans search it here: a value in it was served. It never
   * clears its answer, which may have issued any value the probe adds past the cut.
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
  /** Reads that rode a token a probe's own answer minted (`[]`: none is attested), in the order they are tried. */
  readonly mintedReach: readonly AuthBypassMintedReachWitness[]
}

export interface AuthBypassCausalInput extends AuthBypassScope {
  /** The round's own exchanges; every other fact of the projection is the rest of the run, which only rejects. */
  readonly roundIds: ReadonlySet<string>
  /** The declared denied controls and served probes, each an arm this projection minted. */
  readonly controls: readonly CustodyArm[]
  readonly probes: readonly CustodyArm[]
  /** Every hop the host recorded no status of; the status this projection shows of one is a placeholder. */
  readonly unansweredIds: ReadonlySet<string>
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
  | 'auth_bypass_shared_value_ambiguous'
  | 'auth_bypass_request_unread'
  | 'auth_bypass_content_unproven'
  | BodyReject
  | MintedReachReject

export type AuthBypassDifferential = 'header' | 'query' | 'body'

export type AuthBypassCausalVerdict =
  | {
      readonly confirmed: true
      readonly controlExchangeId: string
      readonly probeExchangeId: string
      readonly differential: AuthBypassDifferential
      /** The token the probe minted and the gated read it opened, when that is the content proof. */
      readonly mintedReach: AuthBypassMintedReachWitness | null
    }
  | {
      readonly confirmed: false
      readonly rejectedBy: AuthBypassCausalReject
      /** The code of the shared kernel stage that refused the pair (`null`: a guard of this adapter did). */
      readonly stageCode: string | null
      readonly reason: string
      /** The typed cause behind the `self_sabotaged_control` stage code (`null`: any other refusal). */
      readonly selfSabotageCause: SelfSabotageCause | null
    }

type Miss = Extract<AuthBypassCausalVerdict, { readonly confirmed: false }>
const no = (
  rejectedBy: AuthBypassCausalReject,
  reason: string,
  stageCode: string | null = null,
  selfSabotageCause: SelfSabotageCause | null = null,
): Miss => Object.freeze({ confirmed: false, rejectedBy, stageCode, reason, selfSabotageCause })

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
      ...hostStampsOf(fact),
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
  if (!legit.ok) {
    const { reason, rejectedBy, selfSabotageCause } = legit
    return no('auth_bypass_control_illegitimate', reason, rejectedBy, selfSabotageCause)
  }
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
const addedHeaderValues = (control: RunEntry, probe: RunEntry): readonly string[] =>
  addedCarriers(control, probe).flatMap(({ plane, value }) =>
    plane === 'cookie' || (plane === 'header' && value !== '') ? [value] : [],
  )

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

/** Every query and body value the probe sends and the control does not. */
function addedValues(control: ArmEntry, probe: ArmEntry): readonly string[] {
  const base = requestValues(control).values
  return [...requestValues(probe).values].filter(v => !base.has(v))
}

/** A served answer the seal cannot read whole: it may have issued the very value the probe adds. */
function mayHideIssuedValue({ servedText, step }: ArmEntry): boolean {
  const o = foldStatus(step.status)
  return servedText === null && (outcomeIsOk(o) || outcomeIsRedirect(o))
}

/**
 * A cut answer that may have issued a value the probe adds, or the exchange that already carried one: neither denied,
 * nor provably after the probe, nor the probe's own request again. Any doubt (unordered, or a body with no single
 * reading) keeps the exchange as a source, in the round or outside it.
 */
function ownCredentialMiss(
  p: FactEvidenceProjection,
  control: ArmEntry,
  probe: ArmEntry,
  ledger: readonly ArmEntry[],
  prior: readonly ArmEntry[],
  unanswered: readonly UnansweredHop[],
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
  const { responseCodes } = addedCodes(spelled, addedHeaderValues(control, probe))
  const issuable = responseCodes.length > 0
  const added = spelled.filter(carriesIdGradeRun)
  if (added.length === 0 && !issuable) return null
  const afterProbe = (e: ArmEntry): boolean => isBefore(p, probe, e)
  const earlier = [...prior, ...ledger].filter(
    e =>
      e.exchangeId !== probe.exchangeId &&
      (e.origin === undefined || e.origin === probe.origin) &&
      !afterProbe(e),
  )
  const unread = unanswered.filter(u => mayShareOrigin(u, probe) && !afterProbe(u.entry))
  const sources: readonly RunEntry[] = [
    ...earlier.filter(
      e => e.exchangeId !== control.exchangeId && !isDeniedFor(probe, e) && !isReplay(probe, e),
    ),
    ...unread.map(u => u.entry),
  ]
  const source = sources.find(e => resendsValue(e, added))
  if (source !== undefined)
    return no(
      'auth_bypass_own_credential',
      `the probe re-sends a value exchange "${source.exchangeId}" already sent on another operation (the prober's own credential)`,
    )
  // The kept part of a cut answer never shows that the part past the cut issued nothing. An id-grade value counts here and
  // below though `issuable` exempts it: an owner may set, and an answer list, a code grouped like an IP address.
  const cut = earlier.find(mayHideIssuedValue)
  if (cut !== undefined)
    return no(
      'auth_bypass_ledger_unsealed',
      `the served body of "${cut.exchangeId}" has no whole reading and may have issued the value the probe adds`,
    )
  // The recorded text of an unread request shows its text fields alone: a part the host only hashed may hold the value.
  const hashed =
    unread.find(u => u.entry.sentText === null)?.entry ??
    prior.find(
      e =>
        e.sentText === null &&
        e.origin === probe.origin &&
        !isDeniedFor(probe, e) &&
        !afterProbe(e),
    )
  if (hashed === undefined) return null
  return no(
    'auth_bypass_ledger_unsealed',
    `the request body of "${hashed.exchangeId}" has no whole reading and may have sent the value the probe adds`,
  )
}

/** Asked last, of a pair that would confirm: an earlier request sent, or answer issued, a code the probe adds. */
function ownCodeMiss(
  control: ArmEntry,
  round: ContentRound,
  keptRequests: AuthBypassScope['keptRequests'],
): Miss | null {
  const spelled = addedValues(control, round.probe).flatMap(leafReadings)
  const codes = addedCodes(spelled, addedHeaderValues(control, round.probe))
  const source = codeSource(round, codes, keptRequests)
  if (source === undefined) return null
  return no(
    'auth_bypass_shared_value_ambiguous',
    `"${source.exchangeId}" sent or was served the added value: a forged identity selector or an access code (see source)`,
  )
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

/** Two exchanges reached one host-attested universe (`same`) or two (`other`); `unknown`: either may have reached any. */
function universeRelation(
  universes: AuthBypassScope['universes'],
  a: Pick<RunEntry, 'exchangeId'>,
  b: Pick<RunEntry, 'exchangeId'>,
): UniverseRelation {
  const [x, y] = [universes.get(a.exchangeId), universes.get(b.exchangeId)]
  const isAttested = (u: KernelHandleUniverse | undefined): u is KernelHandleUniverse =>
    u?.kind === 'canonical' || (u?.kind === 'fork' && u.forkId !== '')
  if (!isAttested(x) || !isAttested(y)) return 'unknown'
  if (x.kind === 'fork' && y.kind === 'fork') return x.forkId === y.forkId ? 'same' : 'other'
  return x.kind === y.kind ? 'same' : 'other'
}

/**
 * Both arms met the policy of one attested universe and the hop reached another. Universes are isolated copies, so the
 * hop changed no policy the arms met. Arms of two universes, or any unattested exchange, isolate nothing.
 */
const isOnOtherUniverse = (
  universes: AuthBypassScope['universes'],
  control: ArmEntry,
  probe: ArmEntry,
  e: RunEntry,
): boolean =>
  universeRelation(universes, control, probe) === 'same' &&
  universeRelation(universes, control, e) === 'other'

/**
 * A write between the two arms, whoever sent it, in whichever round and whatever it names: an owner's settings change or
 * a share opens the operation as well as any bypass does. A hop the host order does not place before both arms or after
 * both counts; one on another state universe than theirs does not. A hop without a status counts whatever it asked for,
 * and one the target may still carry out counts from the moment it was sent.
 */
function interveningWriteMiss(
  p: FactEvidenceProjection,
  control: ArmEntry,
  probe: ArmEntry,
  run: readonly ArmEntry[],
  unanswered: readonly UnansweredHop[],
  universes: AuthBypassScope['universes'],
): Miss | null {
  const arms = [control, probe]
  const pending = unanswered.find(
    u =>
      mayShareOrigin(u, probe) &&
      !isOnOtherUniverse(universes, control, probe, u.entry) &&
      !arms.every(arm => isBefore(p, arm, u.entry)) &&
      (mayLandLate(p, u) || !arms.every(arm => isBefore(p, u.entry, arm))),
  )
  if (pending !== undefined)
    return no(
      'auth_bypass_control_illegitimate',
      `the request "${pending.entry.exchangeId}" got no answer and may have opened the operation between the denied ` +
        'control and the probe',
    )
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

/** An answer without a status may be a public page or a refusal that shows the value, and nobody read it whole. */
function unreadAnswerMiss(probe: ArmEntry, unanswered: readonly UnansweredHop[]): Miss | null {
  const u = unanswered.find(x => x.hasResponseBytes && mayShareOrigin(x, probe))
  return u === undefined
    ? null
    : no(
        'auth_bypass_ledger_unsealed',
        `the answer of "${u.entry.exchangeId}" has no status, so nothing shows what it issued or to whom`,
      )
}

/** What shows that the probe reached protected data or state: its own answer, or a token that answer minted. */
type ContentProof =
  | { readonly kind: 'reached'; readonly mintedReach: AuthBypassMintedReachWitness | null }
  | { readonly kind: 'missed'; readonly miss: Miss }

/**
 * The pair crossed the gate; only a wire fact shows that it reached protected data or state. A write is judged on its
 * readback before its own answer, which may say no more than `{"ok":true}`: a bare acknowledgement of a write leaves the
 * premise open, where a bare answer to a read shows that nothing was reached. A minted token is asked about last.
 */
function contentProof(
  round: MintedReachRound,
  witnesses: readonly AuthBypassMintedReachWitness[],
): ContentProof {
  if (stateDeltaWitness(round) !== 'none') return { kind: 'reached', mintedReach: null }
  const gap = bodyGap(round.control, round.probe)
  const isBareWriteAck =
    gap?.rejectedBy === 'auth_bypass_body_trivial' && isWrite(round.p, round.probe)
  if (gap !== null && !isBareWriteAck)
    return { kind: 'missed', miss: no(gap.rejectedBy, gap.reason) }
  if (gap === null && servedContentWitness(round) !== 'none')
    return { kind: 'reached', mintedReach: null }
  let miss = no(
    'auth_bypass_content_unproven',
    'no host canary, owner-seeded value of an authenticated read, or readback change shows what the probe reached, and ' +
      'no token it minted is shown to open the data of another user',
  )
  for (const witness of witnesses) {
    if (witness.issuerExchangeId !== round.probe.exchangeId) continue
    const reach = evaluateMintedCredentialReach(witness, round)
    if (reach.proven) return { kind: 'reached', mintedReach: witness }
    miss = no(reach.rejectedBy, reach.reason)
  }
  return { kind: 'missed', miss }
}

/** Settles the round's `auth_bypass` differential: the first control / probe pair every guard passes, else the last miss. */
export function adaptAuthBypass(
  input: AuthBypassCausalInput,
  p: FactEvidenceProjection,
): AuthBypassCausalVerdict {
  const { controls, probes, targetOrigin, roundIds, canaries, universes, unansweredIds } = input
  if (controls.length === 0 || probes.length === 0)
    return no('auth_bypass_arms_missing', 'the proof needs one denied control and one served probe')
  if (![...controls, ...probes].every(p.owns))
    return no('auth_bypass_arm_foreign', 'an arm was not minted by this projection')
  if (![...controls, ...probes].every(a => roundIds.has(a.fact.exchangeId)))
    return no('auth_bypass_arms_missing', 'a declared arm is not in the round ledger')
  const ledger: ArmEntry[] = []
  /** The round and the rest of the run, in the sealed order. */
  const run: ArmEntry[] = []
  const unanswered: UnansweredHop[] = []
  const probeIds = new Set(probes.map(a => a.fact.exchangeId))
  const controlIds = new Set(controls.map(a => a.fact.exchangeId))
  for (const fact of p.facts) {
    const arm = p.arm(fact)
    if (arm === null)
      return no('auth_bypass_ledger_unsealed', `exchange "${fact.exchangeId}" did not seal`)
    const id = fact.exchangeId
    if (!roundIds.has(id) || unansweredIds.has(id)) {
      const entry = priorEntryOf(p, arm, input)
      if (entry === null)
        return no(
          'auth_bypass_ledger_unsealed',
          `the request body of "${id}" has no whole reading and no recorded text, so it may have sent any value`,
        )
      if (unansweredIds.has(id))
        unanswered.push(unansweredHopOf(p, entry, input.keptAnswers.get(id) ?? ''))
      else run.push(entry)
      continue
    }
    const role = controlIds.has(id) ? 'control' : probeIds.has(id) ? 'probe' : 'setup'
    const entry = entryOf(p, arm, role)
    if (entry.sentText === null)
      return no('auth_bypass_request_unread', `the request body of "${id}" has no whole reading`)
    ledger.push(entry)
    run.push(entry)
  }
  const cited = [...ledger, ...unanswered.map(u => u.entry).filter(e => roundIds.has(e.exchangeId))]
  const offTarget = citedOriginGap(normalizeExchangeOrigin, targetOrigin, cited, [])
  if (offTarget !== null) return no('auth_bypass_arm_foreign', offTarget)
  const prior = run.filter(e => !roundIds.has(e.exchangeId))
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
      const round: MintedReachRound = {
        ...{ p, probe, control, ledger, prior, unanswered, canaries },
        isSameOperation: e => sameOperation(e, probe),
        isDenied: e => isDeniedFor(probe, e),
        added: addedCarriers(control, probe),
        isOneRoute: (a, b) => a.origin === b.origin && sameOperation(a, b),
        crossesGateOf: (denied, crossed) =>
          !isOnOtherUniverse(universes, denied, denied, crossed) &&
          differentialOf(denied, crossed) !== null &&
          interveningWriteMiss(p, denied, crossed, run, unanswered, universes) === null,
        universeRelation: (a, b) => universeRelation(universes, a, b),
        isOnePolicy: (a, b) => interveningWriteMiss(p, a, b, run, unanswered, universes) === null,
      }
      const gateMiss =
        controlMiss(control, probe, run) ??
        (differential === null
          ? no('auth_bypass_differential_missing', 'the probe adds nothing readable to the control')
          : (principalMiss(control, probe, differential) ??
            ownCredentialMiss(p, control, probe, ledger, prior, unanswered) ??
            unreadAnswerMiss(probe, unanswered) ??
            interveningWriteMiss(p, control, probe, run, unanswered, universes)))
      if (gateMiss !== null || differential === null) {
        miss = gateMiss ?? miss
        continue
      }
      const content = contentProof(round, input.mintedReach)
      const lastMiss =
        content.kind === 'missed' ? content.miss : ownCodeMiss(control, round, input.keptRequests)
      if (content.kind === 'reached' && lastMiss === null)
        return Object.freeze({
          confirmed: true,
          controlExchangeId: control.exchangeId,
          probeExchangeId: probe.exchangeId,
          ...{ differential, mintedReach: content.mintedReach },
        })
      miss = lastMiss ?? miss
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

/** No HTTP status: `foldStatus` reads no outcome from it. */
const UNANSWERED_STATUS = 0

/** Seals the round and the rest of the run into one projection, resolves the round's arms there and settles them. */
export function settleAuthBypassLedger(round: AuthBypassRound): AuthBypassCausalVerdict {
  // The seal trims a request target, so two targets that differ in an outer space alone would read as one request.
  const merged = mergeRunLedger(round.priorRun, round.ledger)
  if (merged === null || !merged.every(e => e.pathAndQuery === e.pathAndQuery?.trim()))
    return UNSEALED_RUN
  // The seal admits no exchange without a status. The placeholder admits its request and its place, on one integrity with
  // the rest of the run, and `unansweredIds` keeps the hop from every reader of an outcome.
  const unansweredIds = new Set(
    merged.filter(e => !Number.isFinite(e.status ?? NaN)).map(e => e.exchangeId),
  )
  const sealed = sealLedger(
    merged.map(e => (unansweredIds.has(e.exchangeId) ? { ...e, status: UNANSWERED_STATUS } : e)),
  )
  if (sealed === null) return UNSEALED_RUN
  const roundIds = new Set(round.ledger.map(e => e.exchangeId))
  const armsOf = (ids: readonly string[]): readonly CustodyArm[] =>
    ids.flatMap(id => (unansweredIds.has(id) ? [] : (sealed.arms.get(id) ?? [])))
  const [controls, probes] = [armsOf(round.controls), armsOf(round.probes)]
  return controls.length === round.controls.length && probes.length === round.probes.length
    ? adaptAuthBypass({ ...round, roundIds, controls, probes, unansweredIds }, sealed.p)
    : no('auth_bypass_arms_missing', 'a declared arm is not in the round ledger')
}
