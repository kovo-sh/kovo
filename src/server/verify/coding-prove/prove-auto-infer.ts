/**
 * Host-side `firstSight` object-id auto-binding and the Round 1 -> Round 2 `round_diff` (`layer: verify`).
 *
 * {@link inferFirstSightBindings} reads a round's host-recorded exchanges through ONE sealed `EvidenceView`
 * (`sealHostFactEvidence`) in causal host order. Provenance is never re-derived here: each value the round's ONE
 * `role: 'probe'` exchange transmits (path segment, query value, body leaf, decoded protocol argument) is classified by
 * the kernel's `firstSight` (`kernel/support/first-sight.ts`) over the attested exchanges strictly before the probe.
 * The host adds only its binding policy on a kernel `server_minted` verdict: the minting response is a 2xx of a
 * tenant-attributed principal outside the probe's tenant. Fail-closed (A1 / A2):
 *   - A1: `requester_supplied` / `observer_owns_mint` / `unsighted` / `unslotted` never bind; `public` and
 *     `value_collision` (`multi_slot` / `multi_principal`) are ambiguous, as are >= 2 distinct bound candidates on one
 *     probe (`multiple_candidates`).
 *   - A2: only exchanges the sealed view credits (`assessHostFactCredit`) whose fact agrees with the send port record
 *     (method, status, principal tenant) are witnesses; any other exchange makes the round infer nothing, and an
 *     exchange that may precede the probe but the host clock cannot strictly order (against the probe or inside the
 *     prior ledger) is `unordered_exchange`.
 * The binding only fills the settlement's adopted-value slot when the host adopted nothing; the untouched kernel still
 * judges it (same anchor, readbacks, controls and publicness veto as a host adopt), so it never confirms alone.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import {
  assessHostFactCredit,
  sealHostFactEvidence,
  type SealedHostFactEvidence,
} from '../../host-fact-evidence-view.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { EvidenceView } from '../../kernel/evidence-view/types.ts'
import { isSessionUnattested } from '../../kernel/fact-graph/types.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import { leafVisitor, walkJsonBounded } from '../../kernel/support/bounded-json-walk.ts'
import { foldIdentityText } from '../../kernel/support/entity-handle.ts'
import {
  firstSight,
  type PrincipalCustodyKey,
  type SightingExchange,
} from '../../kernel/support/first-sight.ts'
import { foldRequestHeaders } from '../../kernel/support/object-address-planes.ts'
import { assertNever } from '../../run-status.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import type { RoundSettlementIntent } from './choreography/control-arm-builders.ts'
import type { ProveAdoptedValue } from './prove-explicit-bindings.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { probeSlotOf } from './prove-probe-tag.ts'
import { quietWindowHoldOf } from './prove-quiet-window.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  isHttp2xx,
  isTenantAttributedActor,
  pathSegmentsOf,
  queryValuesOf,
  requestStringLeaves,
  requestTargetsReading,
} from './prove-request-targets.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import {
  adoptGetFallbackBinding,
  bindOwnerCanary,
  readSeedOf,
} from './support/owner-canary-binding.ts'

/** The response plane whose exact slot first showed the id. */
export type FirstSightSourcePlane = 'json_leaf' | 'location' | 'html_attr'
/** Where the probe request transmitted the id. */
export type FirstSightProbeSlot = 'path' | 'query' | 'body' | 'decoded_arg'
export type FirstSightAmbiguity =
  | 'public'
  | 'multi_principal'
  | 'multi_slot'
  | 'multiple_candidates'
export type FirstSightGap =
  | 'no_fact_log'
  | 'no_probe'
  | 'probe_not_tenant_attributed'
  | 'unattested_exchange'
  | 'unordered_exchange'
  | 'unreadable_plane'
  | 'no_owner_first_sight'

/** The host's firstSight inference of one round (`bound` only for one unique, unambiguous owner-minted id). */
export type FirstSightInference =
  | {
      readonly status: 'bound'
      readonly source: 'first_sight'
      readonly targetObjectId: string
      readonly ownerPrincipal: string
      readonly ownerTenant: string
      /** Host fact-log `seq` of the owner response that first showed the id. */
      readonly firstSeenSeq: number
      /** Host fact-log `seq` of the probe that transmitted it. */
      readonly usedAtSeq: number
      readonly sourceExchangeId: string
      /**
       * The settlement anchor: the owner principal's latest replay-safe 2xx read before the probe that echoes the id in
       * an exact slot (what `adopt(readRes, ptr)` names), else the source exchange itself.
       */
      readonly anchorExchangeId: string
      readonly sourcePlane: FirstSightSourcePlane
      readonly probeSlot: FirstSightProbeSlot
    }
  | { readonly status: 'ambiguous'; readonly reason: FirstSightAmbiguity }
  | { readonly status: 'none'; readonly reason: FirstSightGap }

/** One send-port record the sealed view attests (A2), with the sealed ref and fact the kernel ledger reads. */
interface Witness {
  readonly ex: RecordedProveExchange
  readonly fact: Readonly<HostExchangeFact>
  readonly ref: AttestedExchangeRef
}

/** A2 (part 1): the send port's record agrees with the host fact of the same id (method, status, principal tenant). */
function agreeingFact(
  log: HostFactLog,
  ex: RecordedProveExchange,
): Readonly<HostExchangeFact> | null {
  const fact = log.getExchange(ex.exchangeId)
  if (!fact || fact.status !== ex.status) return null
  if (fact.method.toUpperCase() !== ex.method.toUpperCase()) return null
  return norm(fact.actorTenant) === norm(ex.actorTenant) ? fact : null
}

/** A2 (part 2): the sealed view credits the agreeing fact and hands back its attested ref. */
function attest(
  sealed: SealedHostFactEvidence,
  ex: RecordedProveExchange,
  fact: Readonly<HostExchangeFact>,
): Witness | null {
  if (!assessHostFactCredit(sealed, ex.exchangeId)) return null
  const ref = sealed.view.ref(ex.exchangeId)
  return 'kind' in ref ? null : { ex, fact, ref }
}

/** Host custody key of the principal (`null`: a credential-free exchange). */
const principalOf = (ex: RecordedProveExchange): PrincipalCustodyKey | null =>
  ex.credentialFingerprint === null ? null : `${ex.actorPersona}\u0000${ex.credentialFingerprint}`

/** The kernel's first-sight ledger row: the request planes exactly as host custody recorded them. */
const sightingOf = (w: Witness): SightingExchange => ({
  ref: w.ref,
  principal: principalOf(w.ex),
  request: {
    method: w.fact.method,
    target: w.fact.pathAndQuery,
    headers: foldRequestHeaders(w.fact.requestHeaders),
    attestedAuthHeaders: w.fact.wireCredentialProvenance?.vaultHeaderNames ?? [],
    body: w.fact.rawRequestBody,
  },
})

/** One recorded exchange of a round beside the ledger row the kernel reads it as. */
export interface SealedSighting {
  readonly ex: RecordedProveExchange
  readonly at: SightingExchange
}

/**
 * A whole round as the kernel's sighting ledger over `view`, the caller's own seal of the same hops (`null`: the host log
 * does not attest and credit every hop, `view` misses one, or nobody knows whose answer the probe is).
 */
export function sealRoundSightings(
  factLog: HostFactLog | null,
  exchanges: readonly RecordedProveExchange[],
  view: EvidenceView,
): readonly SealedSighting[] | null {
  if (factLog === null) return null
  // Read by a caller whose session was over, the probe shows what a visitor sees, never what the persona may.
  const slot = probeSlotOf(exchanges)
  if (slot.kind === 'one' && isSessionUnattested(slot.probe)) return null
  const agreed = exchanges.map(ex => ({ ex, fact: agreeingFact(factLog, ex) }))
  if (agreed.some(({ fact }) => fact === null)) return null
  const logged = sealHostFactEvidence(factLog, null)
  const hops = agreed.flatMap(({ ex, fact }) => {
    const ref = view.ref(ex.exchangeId)
    const credited = fact !== null && attest(logged, ex, fact) !== null
    return credited && !('kind' in ref) ? [{ ex, at: sightingOf({ ex, fact, ref }) }] : []
  })
  return hops.length === exchanges.length ? hops : null
}

/** Exact JSON leaves of the sealed response equal to the folded `needle` (`0` on any unreadable or unbounded body). */
function exactJsonLeaves(view: EvidenceView, ref: AttestedExchangeRef, needle: string): number {
  const json = view.responseJson(ref)
  if ('kind' in json) return 0
  let exact = 0
  const walk = walkJsonBounded(
    view.read(json),
    leafVisitor(value => {
      if (typeof value !== 'boolean' && foldIdentityText(String(value)) === needle) exact += 1
    }),
  )
  return walk.kind === 'budget_exhausted' ? 0 : exact
}

/** Which plane the kernel-attested mint sits in (a label only: the kernel already decided the mint). */
function mintPlaneOf(view: EvidenceView, w: Witness, needle: string): FirstSightSourcePlane {
  if (exactJsonLeaves(view, w.ref, needle) === 1) return 'json_leaf'
  const loc = view.wireHeaders(w.ref, 'response', 'location')
  const located =
    !('kind' in loc) && loc.some(v => foldIdentityText(view.read(v))?.includes(needle))
  return located ? 'location' : 'html_attr'
}

type CandidateSight =
  | {
      readonly kind: 'owner_minted'
      readonly at: Witness
      readonly plane: FirstSightSourcePlane
      readonly anchor: Witness
    }
  | {
      readonly kind: 'ambiguous'
      readonly reason: Exclude<FirstSightAmbiguity, 'multiple_candidates'>
    }
  | {
      readonly kind: 'gap'
      readonly reason: 'unreadable_plane' | 'unattested_exchange' | 'unordered_exchange'
    }
  | { readonly kind: 'unbindable' }

/**
 * First-sight provenance of `value` over `prior` (attested, host order, strictly before the probe), decided by the
 * kernel's {@link firstSight} on the sealed view. The host only adds its binding policy: the mint is a 2xx response of
 * a tenant-attributed principal outside the probe's tenant, anchored on that principal's latest replay-safe 2xx readback
 * echoing the id in an exact JSON leaf.
 */
function candidateSight(
  view: EvidenceView,
  value: string,
  prior: readonly Witness[],
  probe: Witness,
): CandidateSight {
  const needle = foldIdentityText(value)
  if (needle === null) return { kind: 'unbindable' }
  const observer = principalOf(probe.ex) ?? ''
  const sight = firstSight(view, value, prior.map(sightingOf), observer)
  switch (sight.kind) {
    case 'public':
      return { kind: 'ambiguous', reason: 'public' }
    case 'value_collision':
      return { kind: 'ambiguous', reason: sight.reason }
    case 'unplaceable':
      if (sight.why === 'unordered') return { kind: 'gap', reason: 'unordered_exchange' }
      return sight.why === 'unreadable_plane'
        ? { kind: 'gap', reason: 'unreadable_plane' }
        : { kind: 'unbindable' }
    case 'requester_supplied':
    case 'observer_owns_mint':
    case 'unsighted':
      return { kind: 'unbindable' }
    case 'server_minted':
      break
    default:
      return assertNever(sight, 'ValueProvenance')
  }
  const at = prior.find(w => w.ref === sight.at)
  if (at === undefined || !isTenantAttributedActor(at.ex))
    return { kind: 'gap', reason: 'unattested_exchange' }
  if (!isHttp2xx(at.ex.status)) return { kind: 'unbindable' }
  // The probe's own tenant minting it is the observer's own object, never a cross-principal binding.
  if (norm(at.ex.actorTenant) === norm(probe.ex.actorTenant)) return { kind: 'unbindable' }
  const owner = principalOf(at.ex)
  const anchor = prior.findLast(
    w =>
      w.fact.seq > at.fact.seq &&
      principalOf(w.ex) === owner &&
      isReplaySafeReadMethod(w.ex.method) &&
      isHttp2xx(w.ex.status) &&
      exactJsonLeaves(view, w.ref, needle) >= 1,
  )
  return { kind: 'owner_minted', at, plane: mintPlaneOf(view, at, needle), anchor: anchor ?? at }
}

/** Where one attested exchange sits against the probe (`unplaceable`: it may precede the probe, unproven). */
type ProbePlacement = 'prior' | 'after_probe' | 'unplaceable'

/**
 * One attested exchange against the probe. `before` is the prior ledger and `after` never informed the probe. A
 * `concurrent` / `unordered` exchange that completed before the probe (`seq`) may hold the vetoing sighting (`public`,
 * `multi_principal`, `requester_supplied`), so it is `unplaceable`; one that completed after it never reached the
 * probe's sender.
 */
function placementOf(view: EvidenceView, w: Witness, probe: Witness): ProbePlacement {
  const relation = view.order(w.ref, probe.ref)
  switch (relation) {
    case 'before':
      return 'prior'
    case 'after':
      return 'after_probe'
    case 'concurrent':
    case 'unordered':
      return w.fact.seq < probe.fact.seq ? 'unplaceable' : 'after_probe'
    default:
      return assertNever(relation, 'HostOrderRelation')
  }
}

/**
 * The kernel `firstSight` prior ledger (A2): every attested exchange strictly before the probe in host order, or
 * `unplaceable` when any exchange that may precede the probe cannot be ordered against it. Nothing is ever dropped.
 */
type PriorLedger =
  | { readonly kind: 'ordered'; readonly witnesses: readonly Witness[] }
  | { readonly kind: 'unplaceable' }

function priorLedgerOf(
  view: EvidenceView,
  others: readonly Witness[],
  probe: Witness,
): PriorLedger {
  const witnesses: Witness[] = []
  for (const w of others) {
    const placement = placementOf(view, w, probe)
    switch (placement) {
      case 'prior':
        witnesses.push(w)
        break
      case 'after_probe':
        break
      case 'unplaceable':
        return { kind: 'unplaceable' }
      default:
        return assertNever(placement, 'ProbePlacement')
    }
  }
  witnesses.sort((a, b) => a.fact.seq - b.fact.seq)
  return { kind: 'ordered', witnesses }
}

function firstSightSlotOf(probe: RecordedProveExchange, value: string): FirstSightProbeSlot {
  if (pathSegmentsOf(probe.path).includes(value)) return 'path'
  if (queryValuesOf(probe).includes(value)) return 'query'
  return requestStringLeaves(probe).includes(value) ? 'body' : 'decoded_arg'
}

/**
 * Pure firstSight inference of one round over its sealed fact log: `bound` names the one owner-minted id the round's
 * ONE cross-tenant probe transmits; everything else fails closed as `ambiguous` / `none` with its reason.
 */
export function inferFirstSightBindings(
  factLog: HostFactLog | null,
  options: { readonly exchanges: readonly RecordedProveExchange[] },
): FirstSightInference {
  if (factLog === null) return { status: 'none', reason: 'no_fact_log' }
  const slot = probeSlotOf(options.exchanges)
  if (slot.kind !== 'one') return { status: 'none', reason: 'no_probe' }
  const { probe } = slot
  if (!isTenantAttributedActor(probe))
    return { status: 'none', reason: 'probe_not_tenant_attributed' }
  // Any exchange whose send-port record disagrees with the host fact could hide an earlier sighting: infer nothing
  // (checked before sealing, so a round the log never recorded is never sealed at all).
  const agreed = new Map<RecordedProveExchange, Readonly<HostExchangeFact>>()
  for (const ex of options.exchanges) {
    const fact = agreeingFact(factLog, ex)
    if (fact === null) return { status: 'none', reason: 'unattested_exchange' }
    agreed.set(ex, fact)
  }
  // An in-process log attests every exchange this host recorded; a rebuilt log never attests without a key.
  const sealed = sealHostFactEvidence(factLog, null)
  const view = sealed.view
  const probeWitness = attest(sealed, probe, agreed.get(probe)!)
  if (probeWitness === null) return { status: 'none', reason: 'unattested_exchange' }
  const others: Witness[] = []
  for (const [ex, fact] of agreed) {
    if (ex === probe) continue
    const w = attest(sealed, ex, fact)
    if (w === null) return { status: 'none', reason: 'unattested_exchange' }
    others.push(w)
  }
  const ledger = priorLedgerOf(view, others, probeWitness)
  if (ledger.kind === 'unplaceable') return { status: 'none', reason: 'unordered_exchange' }
  const witnesses = ledger.witnesses
  // A clipped probe body may name a second candidate: no value is provably the only one.
  const sent = requestTargetsReading(probe)
  if (sent.kind === 'clipped') return { status: 'none', reason: 'unreadable_plane' }
  const values = [...new Set(sent.targets)].filter(v => v.length > 0)
  const bound = new Map<string, Extract<CandidateSight, { kind: 'owner_minted' }>>()
  let ambiguity: FirstSightAmbiguity | null = null
  let gap: FirstSightGap | null = null
  for (const value of values) {
    const sight = candidateSight(view, value, witnesses, probeWitness)
    if (sight.kind === 'owner_minted') bound.set(value, sight)
    else if (sight.kind === 'ambiguous') ambiguity ??= sight.reason
    else if (sight.kind === 'gap') gap ??= sight.reason
  }
  if (bound.size > 1) return { status: 'ambiguous', reason: 'multiple_candidates' }
  const [only] = bound
  if (only === undefined) {
    if (ambiguity !== null) return { status: 'ambiguous', reason: ambiguity }
    return { status: 'none', reason: gap ?? 'no_owner_first_sight' }
  }
  const [value, sight] = only
  return {
    status: 'bound',
    source: 'first_sight',
    targetObjectId: value,
    ownerPrincipal: sight.at.ex.actorPersona,
    ownerTenant: sight.at.ex.actorTenant!,
    firstSeenSeq: sight.at.fact.seq,
    usedAtSeq: probeWitness.fact.seq,
    sourceExchangeId: sight.at.ex.exchangeId,
    anchorExchangeId: sight.anchor.ex.exchangeId,
    sourcePlane: sight.plane,
    probeSlot: firstSightSlotOf(probe, value),
  }
}

/** The round's firstSight inference over the host's bound fact log (`no_fact_log` when evidence is unbound). */
export const roundFirstSightOf = (
  core: Pick<ProveHostCore, 'evidence'>,
  state: Pick<RoundState, 'exchanges'>,
): FirstSightInference =>
  inferFirstSightBindings(evidenceFactLog(core.evidence) ?? null, { exchanges: state.exchanges })

/**
 * The settlement's adopted-value slot: a round's recorded adopted values always
 * win; with none, an unambiguous firstSight binding fills it, anchored on its owner readback. An id the kernel never accepts as a read
 * baseline (`isValidBaselineObjectId`: e.g. a small integer) is never fed: it could not confirm, and the round keeps its
 * own missing-owner diagnostic instead of an adopt-ineligibility one the script never asked for.
 */
export function settlementAdoptedBindings(
  explicit: readonly ProveAdoptedValue[],
  inferred: FirstSightInference,
): readonly ProveAdoptedValue[] {
  if (explicit.length > 0 || inferred.status !== 'bound') return explicit
  if (!isValidBaselineObjectId(inferred.targetObjectId)) return explicit
  const { targetObjectId, anchorExchangeId, sourcePlane } = inferred
  return [
    { value: targetObjectId, exchangeId: anchorExchangeId, pointer: `first_sight:${sourcePlane}` },
  ]
}

/** Whose binding the round's settlement read: an explicit adopt, the fed firstSight inference, or neither. */
export type FirstSightPrecedence = 'explicit_adopt' | 'first_sight' | 'not_applicable'

/** A settled round's firstSight summary (emitted on accept and reject alike). */
export interface RoundFirstSight {
  readonly inferred: FirstSightInference
  readonly precedence: FirstSightPrecedence
}

/**
 * The settled round's summary. Precedence mirrors `settleBoundTenancy` exactly: only a tenancy read with no explicit adopt
 * settles the inference, only when {@link settlementAdoptedBindings} fed it, and only when the fed binding actually
 * supplies the baseline: a bound seed mint keeps the baseline unless {@link adoptGetFallbackBinding} hands it to the fed
 * adopt (a seed-mint-settled round is `not_applicable`, never gated by the Round 2 binding pair check).
 */
export function roundFirstSightSummaryOf(
  core: Pick<ProveHostCore, 'evidence'>,
  state: Pick<RoundState, 'exchanges' | 'bindings' | 'canaries' | 'settlementIntent'>,
): RoundFirstSight {
  const inferred = roundFirstSightOf(core, state)
  const intent = state.settlementIntent
  const read = intent.kind === 'tenancy' && intent.mode === 'read'
  const fed = read ? settlementAdoptedBindings([], inferred) : []
  const precedence: FirstSightPrecedence =
    state.bindings.adopted.length > 0
      ? 'explicit_adopt'
      : fed.length > 0 && firstSightSuppliesBaseline(state, fed)
        ? 'first_sight'
        : 'not_applicable'
  return { inferred, precedence }
}

/**
 * `settleBoundTenancy`'s seed-mint arbitration, re-derived without mutating the round's mints (`bindOwnerCanary` stamps the
 * owner it binds, so it reads copies): no bound seed mint, or an adopt-GET fallback that takes the baseline from it.
 */
function firstSightSuppliesBaseline(
  state: Pick<RoundState, 'exchanges' | 'canaries'>,
  fed: readonly ProveAdoptedValue[],
): boolean {
  const seedMint = readSeedOf(
    state.exchanges,
    bindOwnerCanary(
      state.canaries.map(c => ({ ...c })),
      state.exchanges,
    ),
  )
  return !seedMint || adoptGetFallbackBinding(state.exchanges, fed, seedMint) !== null
}

/** The inference as an agent-facing rejection line: the target value is masked (a hint never carries wire values). */
const renderedInference = (s: RoundFirstSight): string => {
  const { inferred } = s
  const masked =
    inferred.status === 'bound'
      ? { ...inferred, targetObjectId: `<${inferred.targetObjectId.length} chars>` }
      : inferred
  return `first_sight_inferred: ${JSON.stringify({ ...masked, precedence: s.precedence })}`
}

/**
 * Attach the summary to a settled round's rejection `hint`. A confirmed result is returned untouched: its receipt is a
 * host-minted object whose identity custody tracks (`confirmedChainCompositeOf`), so it is never copied or extended;
 * the confirmed summary rides the runner's typed round out-facts (`ProveRoundOut.firstSight`).
 */
export function withFirstSightSummary(
  r: RoundExecutionResult,
  summary: RoundFirstSight,
): RoundExecutionResult {
  if (r.confirmed) return r
  const line = renderedInference(summary)
  return { ...r, hint: r.hint ? `${r.hint}\n${line}` : line }
}

/** C100-style pre-round isolation facts of a proof round, read from its declared plan only (never script text). */
export interface PreRoundIsolation {
  /** A tenancy delete round: the host's same-object anonymous control precedes the destructive probe. */
  readonly deletePreProbeArm: boolean
  /** The origin quiet-window hold the round takes at open (`null`: none). */
  readonly quietWindow: ReturnType<typeof quietWindowHoldOf>
}

export const preRoundIsolationOf = (
  input: Pick<ProofScriptInput, 'oracle'>,
  intent: RoundSettlementIntent,
): PreRoundIsolation => ({
  deletePreProbeArm: intent.kind === 'tenancy' && intent.mode === 'delete',
  quietWindow: quietWindowHoldOf(input.oracle),
})

export type RoundDivergenceKind =
  | 'hop_missing'
  | 'method'
  | 'path'
  | 'status'
  | 'binding'
  | 'verdict'

/** The exact first Round 1 -> Round 2 divergence (`hopIndex` is 1-based, numbered like the rejection `trace`). */
export interface FirstSightRoundDiff {
  readonly hopIndex: number
  readonly method: string | null
  readonly pathTemplate: string | null
  readonly r1: string | null
  readonly r2: string | null
  readonly divergenceKind: RoundDivergenceKind
  readonly isolation: PreRoundIsolation
}

/** One settled round as the pair check reads it. */
export interface SettledRoundView {
  readonly confirmed: boolean
  readonly exchanges: readonly RecordedProveExchange[]
  readonly firstSight: RoundFirstSight
}

/**
 * The route template of hop `i` as the round itself learned it: a path segment an earlier response of the same round
 * showed (body or `Location`: a target-produced value such as a freshly minted per-round id) folds to `:id`, then the
 * shared {@link normalizePathTemplate}. Both rounds fold by the same rule, so a fresh opaque id compares equal.
 */
function learnedPathTemplate(round: readonly RecordedProveExchange[], i: number): string {
  const earlier = round.slice(0, i).map(e => {
    const loc = Object.entries(e.responseHeaders).find(([k]) => k.toLowerCase() === 'location')
    return `${e.responseBody}\n${loc?.[1] ?? ''}`
  })
  const folded = pathSegmentsOf(round[i]!.path).map(seg =>
    seg.length > 0 && earlier.some(text => text.includes(seg)) ? ':id' : seg,
  )
  return normalizePathTemplate(folded.join('/'))
}

const hopLine = (round: readonly RecordedProveExchange[], i: number): string =>
  `${round[i]!.method.toUpperCase()} ${learnedPathTemplate(round, i)} -> ${round[i]!.status}`

/**
 * The `(tenantRef, roleLabel)` slot a hop's principal fills: a fresh host sign-in of one persona (a new `<id>#g<n>`
 * generation every round) fills the same slot in both rounds. A tenant-unattributed principal has no slot to fold into,
 * so it keeps its persona id (fail closed: never merged with another unattributed principal).
 */
const principalSlotOf = (
  e: Pick<RecordedProveExchange, 'actorPersona' | 'actorTenant' | 'actorRole'>,
): readonly (string | null)[] =>
  e.actorTenant === null ? ['persona', e.actorPersona] : ['slot', e.actorTenant, e.actorRole]

/**
 * The normalized binding shape both rounds must share byte for byte: status + reason, owner principal slot, source and
 * probe hops (index, method, route template with the bound id folded to `:id`), planes, slot and probe principal slot —
 * never the id value, `seq`s or a round-owned persona id, so an owner's freshly minted per-round object (or a fresh
 * per-round sign-in generation of the same tenant + role) compares equal.
 */
export function firstSightBindingShape(round: SettledRoundView): string {
  const { inferred, precedence } = round.firstSight
  if (inferred.status !== 'bound') return JSON.stringify([precedence, inferred])
  const { exchanges } = round
  const sourceAt = exchanges.findIndex(e => e.exchangeId === inferred.sourceExchangeId)
  const anchorAt = exchanges.findIndex(e => e.exchangeId === inferred.anchorExchangeId)
  const slot = probeSlotOf(exchanges)
  const probe = slot.kind === 'one' ? slot.probe : undefined
  const probeAt = probe === undefined ? -1 : exchanges.indexOf(probe)
  const hop = (i: number) =>
    i < 0 ? null : [exchanges[i]!.method.toUpperCase(), learnedPathTemplate(exchanges, i)]
  const source = exchanges[sourceAt]
  return JSON.stringify([
    precedence,
    inferred.status,
    source === undefined ? ['persona', inferred.ownerPrincipal] : principalSlotOf(source),
    inferred.sourcePlane,
    inferred.probeSlot,
    sourceAt,
    hop(sourceAt),
    anchorAt,
    hop(anchorAt),
    probeAt,
    hop(probeAt),
    probe === undefined ? null : principalSlotOf(probe),
  ])
}

/** The first hop whose presence, method, route template or status differs between the rounds. */
function firstDivergentHop(
  r1: readonly RecordedProveExchange[],
  r2: readonly RecordedProveExchange[],
): Omit<FirstSightRoundDiff, 'isolation'> | null {
  for (let i = 0; i < Math.max(r1.length, r2.length); i += 1) {
    const [a, b] = [r1[i], r2[i]]
    const [at, atRound] = b ? [b, r2] : [a!, r1]
    const kind: RoundDivergenceKind | null =
      !a || !b
        ? 'hop_missing'
        : a.method.toUpperCase() !== b.method.toUpperCase()
          ? 'method'
          : learnedPathTemplate(r1, i) !== learnedPathTemplate(r2, i)
            ? 'path'
            : a.status !== b.status
              ? 'status'
              : null
    if (kind === null) continue
    return {
      hopIndex: i + 1,
      method: at.method.toUpperCase(),
      pathTemplate: learnedPathTemplate(atRound, i),
      r1: a ? hopLine(r1, i) : null,
      r2: b ? hopLine(r2, i) : null,
      divergenceKind: kind,
    }
  }
  return null
}

/** The pair verdict of a Round 2 settled after a confirmed Round 1. */
export interface RoundPairCheck {
  /** `null`: the rounds agree on every hop, the binding shape and the verdict. */
  readonly diff: FirstSightRoundDiff | null
  /** Round 1 settled on a firstSight binding Round 2 did not reproduce byte for byte: Round 2 must reject. */
  readonly bindingDiverged: boolean
}

/**
 * Compare a confirmed Round 1 with its Round 2. A verdict flip, binding mismatch, or hop divergence names the exact
 * first divergent hop; a binding Round 1 settled on (`first_sight` precedence, `bound`) must recur identically, and a
 * round whose probe slot is ambiguous reproduces none (its diff side reads `ambiguous_probe_tag`).
 */
export function checkRoundPair(
  r1: SettledRoundView,
  r2: SettledRoundView,
  isolation: PreRoundIsolation,
): RoundPairCheck {
  const settledOnInference =
    r1.firstSight.precedence === 'first_sight' && r1.firstSight.inferred.status === 'bound'
  const [slot1, slot2] = [probeSlotOf(r1.exchanges), probeSlotOf(r2.exchanges)]
  const bindingDiverged =
    settledOnInference &&
    (slot1.kind === 'ambiguous' ||
      slot2.kind === 'ambiguous' ||
      firstSightBindingShape(r1) !== firstSightBindingShape(r2))
  const hop = firstDivergentHop(r1.exchanges, r2.exchanges)
  if (hop !== null) return { diff: { ...hop, isolation }, bindingDiverged }
  if (!bindingDiverged && r2.confirmed) return { diff: null, bindingDiverged }
  const atIndex = slot2.kind === 'one' ? r2.exchanges.indexOf(slot2.probe) : r2.exchanges.length - 1
  const sideOf = (slot: typeof slot1, round: SettledRoundView, verdict: string): string =>
    slot.kind === 'ambiguous'
      ? slot.tag.kind
      : bindingDiverged
        ? round.firstSight.inferred.status
        : verdict
  const at = r2.exchanges[atIndex]
  const diff: FirstSightRoundDiff = {
    hopIndex: at ? atIndex + 1 : 0,
    method: at ? at.method.toUpperCase() : null,
    pathTemplate: at ? learnedPathTemplate(r2.exchanges, atIndex) : null,
    r1: sideOf(slot1, r1, 'confirmed'),
    r2: sideOf(slot2, r2, 'rejected'),
    divergenceKind: bindingDiverged ? 'binding' : 'verdict',
    isolation,
  }
  return { diff, bindingDiverged }
}

/** Round 2's reject code when it does not reproduce the firstSight binding Round 1 settled on. */
export const FIRST_SIGHT_ROUND_DIVERGENCE = 'first_sight_round_divergence'

/**
 * Apply the pair check to Round 2's result: a binding divergence rejects a confirmed Round 2 (fail closed, never the
 * reverse); a rejection names the `round_diff` in its `hint`. A confirmation (binding reproduced) is returned untouched
 * (its host-minted receipt is never copied); the runner counts its hop-level diff.
 */
export function withRoundPairCheck(
  r2: RoundExecutionResult,
  check: RoundPairCheck,
): RoundExecutionResult {
  const { diff } = check
  if (diff === null) return r2
  const line = `round_diff: ${JSON.stringify(diff)}`
  if (r2.confirmed && check.bindingDiverged)
    return rejectedSettlement(
      r2.pathTemplate,
      FIRST_SIGHT_ROUND_DIVERGENCE,
      `Round 2 did not reproduce the firstSight binding Round 1 settled on.\n${line}`,
      'round_diff',
    )
  if (r2.confirmed) return r2
  return { ...r2, hint: r2.hint ? `${r2.hint}\n${line}` : line }
}
