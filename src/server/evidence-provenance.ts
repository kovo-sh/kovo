/**
 * Evidence Provenance & Host Custody Boundary (`R3-16`).
 *
 * Separates host-observed bytes, host-minted stamps/challenges, worker-selected pointers,
 * and worker-asserted prose at the TypeScript type level, and constructs the sealed
 * `HostEvidence` view via a strict allowlist so untrusted worker claim scalars
 * (`requiredRole`, `resourceTenant`, `expectControlDenied`, `proofPatterns`, `injectedAtMs`,
 * `conservedBalance`, `oracleEvents`) can never leak into oracle bodies.
 */
import { isPrincipalCredentialHeader } from './core/http/credential-headers.ts'
import { carriesBrokerCutMark } from './core/http/stream-horizon.ts'
import type { JarLineage } from './core/ports/kernel-host-ports.ts'
import { sealLiveEvidenceView } from './kernel/evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from './kernel/evidence-view/types.ts'
import {
  assessEnvelopeCompleteness,
  declaredBodyBytes,
  frameResponseWireBody,
} from './kernel/evidence-view/wire-completeness.ts'
import { isHttp2xx as is2xxStep } from './kernel/fact-graph/predicates.ts'
import { bindEvidence } from './kernel/support/evidence-binding.ts'
import { exactResourceKey } from './kernel/support/resource-identity.ts'
import { normalizedPersonaHandle } from './kernel/support/signed-url-exchange.ts'
import {
  comparePrivilege,
  deniedControlTenantCompatible,
  stepMayMutate,
  stepReadsState,
  type ImpactClass,
  type ImpactStep,
  type RoleName,
} from './oracle-invariants.ts'
import type { ReceiptBrowserTrace, ReceiptOobEvent } from './core/receipts/receipt-records.ts'
import type { ProofReceipt } from './core/receipts/receipt-schemas.ts'
import type { ReceiptTranscript, ReceiptTranscriptEntry } from './proof-receipt.ts'
export { type HostMinted, sealHostMintedMacStamp } from './core/receipts/host-minted-seal.ts'

declare const HOST_OBSERVED_BRAND: unique symbol
declare const HOST_SUPPLIED_BRAND: unique symbol
declare const WORKER_SELECTED_BRAND: unique symbol
declare const WORKER_ASSERTED_BRAND: unique symbol
declare const HOST_EVIDENCE_BRAND: unique symbol

/** Base whose constructor returns its argument, so a subclass's private field lands on that (plain) object. */
class StampTarget {
  constructor(target: object) {
    return target
  }
}

/**
 * Audit 16 C2: the `HostEvidence` seal is a private `#sealed` slot stamped onto the view before it freezes. A symbol
 * property is copied by `Object.getOwnPropertyDescriptors` cloning; a private slot never is (zero module-level state).
 */
class HostEvidenceStamp extends StampTarget {
  readonly #sealed = true
  static stamp<T extends object>(view: T): T {
    new HostEvidenceStamp(view)
    return view
  }
  static holds(value: object): boolean {
    return #sealed in value
  }
}

/** Immutable evidence recorded directly by the host broker/transport/store. */
export type HostObserved<T> = Readonly<T> & { readonly [HOST_OBSERVED_BRAND]: 'host_observed' }

/**
 * A run id or signing key that the host's own caller handed in. Nothing here checks a seal, so it is no `HostMinted`:
 * that type is only for a stamp `sealHostMintedMacStamp` has checked.
 */
export type HostSupplied<T> = Readonly<T> & { readonly [HOST_SUPPLIED_BRAND]: 'host_supplied' }

/** Untrusted selector/pointer chosen by the worker (must be bound to host facts). */
export type WorkerSelected<T> = Readonly<T> & {
  readonly [WORKER_SELECTED_BRAND]: 'worker_selected'
}

/** Untrusted free-text claim or summary authored by the worker (diagnostic display only). */
export type WorkerAsserted<T> = Readonly<T> & {
  readonly [WORKER_ASSERTED_BRAND]: 'worker_asserted'
}

/** Provenance of an exchange's `ImpactStep['arm']` classification (`R3-16`). */
export type ArmProvenance = 'host_assigned' | 'worker_selected'

/**
 * EP-W0 (telemetry only): which host surface put one exchange on the wire. Never a verdict input: a confirmation
 * reads wire facts and host order, not where the traffic came from.
 */
export type ExchangeOriginKind = 'phase0' | 'browser' | 'explore' | 'prove_round' | 'watchdog'

/**
 * EP-W0: the credential custody a hop was sent under, as the broker attested it on the wire (`attested`: a vault
 * credential with its fingerprint and the custody header names it rode; `anonymous`: no attested vault credential).
 */
export type CredentialCustodySnapshot =
  | { readonly kind: 'anonymous' }
  | {
      readonly kind: 'attested'
      readonly fingerprint: string
      readonly vaultHeaderNames: readonly string[]
      /** DJ-RCP S0: the hop's sealed session-jar lineage (`freezeJarLineage`); absent = not yet stamped. */
      readonly jarLineage?: JarLineage
    }

// Module-private provenance tags: no file outside this module can forge a provenance brand (C31 K2).
function asHostObserved<T>(value: T): HostObserved<T> {
  return value as HostObserved<T>
}

/** Takes a run id or key from the host's transcript or policy, never from the receipt a worker wrote. */
function asHostMinted<T>(value: T): HostSupplied<T> {
  return value as HostSupplied<T>
}

function asWorkerSelected<T>(value: T): WorkerSelected<T> {
  return value as WorkerSelected<T>
}

function asWorkerAsserted<T>(value: T): WorkerAsserted<T> {
  return value as WorkerAsserted<T>
}

/**
 * Exhaustive allowlist of `ProofReceipt` fields permitted across the host custody boundary.
 * Every worker scalar outside this set (`requiredRole`, `resourceTenant`, `expectControlDenied`,
 * `proofPatterns`, `injectedAtMs`, `conservedBalance`, untrusted `oracleEvents`, and any future
 * untrusted field) is stripped unconditionally before oracle evaluation.
 */
export const HOST_CUSTODY_RECEIPT_ALLOWLIST = Object.freeze([
  'vulnClass',
  'target',
  'exchangeIds',
  'oobEventIds',
  'browserTraceIds',
  'claimedDelta',
  'oracleEvents',
] as const)

export type HostCustodyAllowedReceiptKey = (typeof HOST_CUSTODY_RECEIPT_ALLOWLIST)[number]

/** Worker scalar fields explicitly excluded from `HostSanitizedReceipt` / `HostEvidence`. */
export const WORKER_STRIPPED_RECEIPT_SCALARS = Object.freeze([
  'requiredRole',
  'resourceTenant',
  'expectControlDenied',
  'proofPatterns',
  'injectedAtMs',
  'conservedBalance',
] as const)

export interface HostSanitizedTarget {
  readonly origin: WorkerSelected<string>
  readonly method?: WorkerSelected<string>
  readonly pathAndQuery?: WorkerSelected<string>
  readonly param?: WorkerSelected<string>
}

/**
 * Strict allowlist projection of a `ProofReceipt` carrying ZERO worker claim scalars.
 * Compile-time omits `requiredRole`, `resourceTenant`, `expectControlDenied`, `proofPatterns`,
 * `injectedAtMs`, and `conservedBalance`, and carries `oracleEvents` ONLY when injected by
 * host policy (`trustedOracleEvents`).
 */
export interface HostSanitizedReceipt {
  readonly vulnClass: WorkerSelected<string>
  readonly target: HostSanitizedTarget
  readonly exchangeIds: HostObserved<readonly string[]>
  readonly oobEventIds: WorkerSelected<readonly string[]>
  readonly browserTraceIds: WorkerSelected<readonly string[]>
  readonly claimedDelta: WorkerAsserted<string>
  readonly oracleEvents?: HostObserved<readonly string[]>
}

/**
 * Sealed host-custody view consumed by receipt/oracle evaluators.
 * Can ONLY be constructed through `constructHostEvidence` (runtime-checked via a private-field
 * stamp — immune to `{ ...genuine, receipt: forged }` spreads and descriptor clones — and compile-time
 * branded via `HOST_EVIDENCE_BRAND`).
 */
export interface HostEvidence {
  readonly [HOST_EVIDENCE_BRAND]: 'host_evidence'
  readonly receipt: HostSanitizedReceipt
  readonly entries: HostObserved<readonly ReceiptTranscriptEntry[]>
  readonly oobEvents: HostObserved<readonly ReceiptOobEvent[]>
  readonly browserTraces: HostObserved<readonly ReceiptBrowserTrace[]>
  readonly oobSigningKey?: HostSupplied<string>
  readonly runId?: HostSupplied<string>
}

/**
 * Strict allowlist sanitizer for single-hop `ProofReceipt` inputs (ZERO spread of untrusted keys).
 * Preserves only allowlisted routing/citation fields + host-ordered `exchangeIds` + explicitly
 * host-trusted `oracleEvents`. All worker scalars (`requiredRole`, `resourceTenant`,
 * `expectControlDenied`, `proofPatterns`, `injectedAtMs`, `conservedBalance`, worker
 * `oracleEvents`, and any unknown/future properties) are unconditionally dropped.
 */
const ALLOWED_RECEIPT_KEY_SET: ReadonlySet<string> = new Set(HOST_CUSTODY_RECEIPT_ALLOWLIST)
const STRIPPED_SCALAR_SET: ReadonlySet<string> = new Set(WORKER_STRIPPED_RECEIPT_SCALARS)

export function sanitizeReceiptByAllowlist(
  receipt: ProofReceipt,
  hostOrderedExchangeIds: readonly string[],
  trustedOracleEvents?: readonly string[],
): ProofReceipt {
  const cleanTarget: ProofReceipt['target'] = {
    origin: receipt.target.origin,
    ...(receipt.target.method !== undefined ? { method: receipt.target.method } : {}),
    ...(receipt.target.pathAndQuery !== undefined
      ? { pathAndQuery: receipt.target.pathAndQuery }
      : {}),
    ...(receipt.target.param !== undefined ? { param: receipt.target.param } : {}),
  }
  const cleanEvents =
    trustedOracleEvents && trustedOracleEvents.length > 0 ? [...trustedOracleEvents] : undefined
  const out: ProofReceipt = {
    vulnClass: receipt.vulnClass,
    target: cleanTarget,
    exchangeIds: [...hostOrderedExchangeIds],
    oobEventIds: [...receipt.oobEventIds],
    browserTraceIds: [...receipt.browserTraceIds],
    claimedDelta: receipt.claimedDelta,
    ...(cleanEvents ? { oracleEvents: cleanEvents } : {}),
  }
  for (const key of Object.keys(out)) {
    if (!ALLOWED_RECEIPT_KEY_SET.has(key) || STRIPPED_SCALAR_SET.has(key)) {
      delete (out as unknown as Record<string, unknown>)[key]
    }
  }
  return out
}

export function buildHostSanitizedReceipt(
  receipt: ProofReceipt,
  hostOrderedExchangeIds: readonly string[],
  trustedOracleEvents?: readonly string[],
): HostSanitizedReceipt {
  const plain = sanitizeReceiptByAllowlist(receipt, hostOrderedExchangeIds, trustedOracleEvents)
  const target: HostSanitizedTarget = Object.freeze({
    origin: asWorkerSelected(plain.target.origin),
    ...(plain.target.method !== undefined ? { method: asWorkerSelected(plain.target.method) } : {}),
    ...(plain.target.pathAndQuery !== undefined
      ? { pathAndQuery: asWorkerSelected(plain.target.pathAndQuery) }
      : {}),
    ...(plain.target.param !== undefined ? { param: asWorkerSelected(plain.target.param) } : {}),
  })
  return Object.freeze({
    vulnClass: asWorkerSelected(plain.vulnClass),
    target,
    exchangeIds: asHostObserved(Object.freeze([...plain.exchangeIds])),
    oobEventIds: asWorkerSelected(Object.freeze([...plain.oobEventIds])),
    browserTraceIds: asWorkerSelected(Object.freeze([...plain.browserTraceIds])),
    claimedDelta: asWorkerAsserted(plain.claimedDelta),
    ...(plain.oracleEvents
      ? { oracleEvents: asHostObserved(Object.freeze([...plain.oracleEvents])) }
      : {}),
  })
}

export interface ConstructHostEvidenceInput {
  readonly receipt: ProofReceipt
  readonly transcript: ReceiptTranscript
  readonly hostOrderedExchangeIds?: readonly string[]
  readonly trustedOracleEvents?: readonly string[]
  readonly runId?: string
}

/**
 * Sole authorized host custody constructor for `HostEvidence`.
 * Applies the strict receipt allowlist, freezes host-observed transcript arrays, and registers the
 * frozen view with the private `HostEvidenceStamp` slot (rejecting casts, spreads and descriptor clones).
 */
export function constructHostEvidence(input: ConstructHostEvidenceInput): HostEvidence {
  const orderedIds = input.hostOrderedExchangeIds ?? input.receipt.exchangeIds
  const sanitized = buildHostSanitizedReceipt(input.receipt, orderedIds, input.trustedOracleEvents)
  const view: Record<string | symbol, unknown> = {
    receipt: sanitized,
    entries: asHostObserved(Object.freeze([...(input.transcript.entries ?? [])])),
    oobEvents: asHostObserved(Object.freeze([...(input.transcript.oobEvents ?? [])])),
    browserTraces: asHostObserved(Object.freeze([...(input.transcript.browserTraces ?? [])])),
    ...(input.transcript.oobSigningKey
      ? { oobSigningKey: asHostMinted(input.transcript.oobSigningKey) }
      : {}),
    ...(input.runId ? { runId: asHostMinted(input.runId) } : {}),
  }
  return Object.freeze(HostEvidenceStamp.stamp(view)) as unknown as HostEvidence
}

/** Runtime verification that `value` is a genuine sealed `HostEvidence` (rejects casts, spreads and descriptor clones). */
export function isHostEvidence(value: unknown): value is HostEvidence {
  return typeof value === 'object' && value !== null && HostEvidenceStamp.holds(value)
}

/** Strict host-owned pre-compiled secret-prefix regexes for disclosure verification (never generic handles, never worker `proofPatterns`). */
const HOST_DISCLOSURE_SECRET_REGEXES: readonly RegExp[] = Object.freeze([
  /\bsk_[a-zA-Z0-9]{2,12}_[0-9a-fA-F]{10,}\b/,
  /\bpk_[a-zA-Z0-9]{2,12}_[0-9a-fA-F]{10,}\b/,
  /\brk_[a-zA-Z0-9]{2,12}_[0-9a-fA-F]{10,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
])

/** Strict host-owned secret-prefix patterns for disclosure verification (never generic handles, never worker `proofPatterns`). */
export const HOST_DISCLOSURE_SECRET_PATTERNS: readonly string[] = Object.freeze(
  HOST_DISCLOSURE_SECRET_REGEXES.map(re => re.source),
)

const HOST_ROLE_RANK: Readonly<Record<string, number>> = {
  viewer: 1,
  member: 2,
  admin: 3,
  owner: 4,
}

/**
 * BH48: the step's principal-credential header values (`isPrincipalCredentialHeader`), one entry per cookie pair. R3-05:
 * sharing ANY one with the probe is a shared credential, so a superset (the probe's bearer plus one more header or
 * cookie) never passes as another principal.
 */
function credentialParts(s: ImpactStep): string[] {
  return Object.entries(s.requestHeaders ?? {})
    .filter(([k]) => isPrincipalCredentialHeader(k, new Set()))
    .flatMap(([k, v]) => {
      const name = k.trim().toLowerCase()
      return (name === 'cookie' ? String(v).split(';') : [String(v)])
        .map(x => x.trim())
        .filter(Boolean)
        .map(x => JSON.stringify([name, x]))
    })
}

/**
 * BH48 / C-BIND-2C: a control witnesses the claim step only through the shared `bindEvidence` `impact_step` object
 * binding: the same method, exact object, decoded operation and canonical arguments (REST body and query included).
 */
const boundToClaimStep = (claim: ImpactStep, citation: ImpactStep): boolean =>
  bindEvidence([{ dimension: 'object', via: 'impact_step', claim, citation }]).bound

const IMPACT_STEP_EPOCH: TimelineEpoch = Object.freeze({ id: 'impact-steps' })
/**
 * C60-S6F (n5): the cited steps sealed into one legacy host-window `EvidenceView`, each by its step id with its own host
 * `seq` (S1d `hydratable_entries` adapter; each record is forwarded whole). An unsequenced step is left out (it orders
 * nothing). `null` = the seal refused the set (a duplicate sequenced id). R3-05: the view only orders, so each entry's
 * target and status are pinned; a sequenced step without a recorded target or status is never left out as unsequenced.
 */
function sealSteps(steps: readonly ImpactStep[]): EvidenceView | null {
  try {
    return sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch: IMPACT_STEP_EPOCH,
      custody: 'legacy_host_window',
      entries: steps.map(s => ({
        ...s,
        exchangeId: s.id,
        step: { ...s, pathAndQuery: '/', status: 0 },
      })),
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
const clockMs = (n: unknown): n is number => typeof n === 'number' && Number.isFinite(n)
/**
 * C60-S6F (n5): `control` completed before `probe` was sent. Sequenced steps order only through the sealed view
 * (`view.order`), and a host wall clock that puts the control still in flight when the probe started never credits.
 * Once any cited step is sequenced, an unsequenced control or probe is unordered (fail closed). Only a wholly
 * unsequenced citation set keeps the caller's transcript order (untimed transcripts). A step outside `steps` precedes
 * nothing.
 */
function controlPrecedesProbe(
  control: ImpactStep,
  probe: ImpactStep,
  steps: readonly ImpactStep[],
): boolean {
  const [ci, pi] = [steps.indexOf(control), steps.indexOf(probe)]
  if (ci < 0 || pi < 0) return false
  const controlEnd = clockMs(control.endedAt) ? control.endedAt : control.startedAt
  if (clockMs(controlEnd) && clockMs(probe.startedAt) && controlEnd > probe.startedAt) return false
  const view = sealSteps(steps)
  if (!view) return false
  const [c, p] = [view.ref(control.id), view.ref(probe.id)]
  if (!('kind' in c) && !('kind' in p)) return view.order(c, p) === 'before'
  return ci < pi && steps.every(s => 'kind' in view.ref(s.id))
}

/**
 * BH48: an authenticated denied control is a PEER denial of an ok probe only when another host persona (distinct,
 * non-anonymous handles on both sides, never a shared credential) was denied (403/404, never 401) the probe's operation
 * on its exact object in a compatible tenant, ranked at least as the probe principal, before a mutating probe. A raw
 * credential no persona vouches for is no principal (R3-05): its 401 is the server authenticating nobody. The probe
 * principal's own denial (bogus child id, other verb), an anonymous control, a lower-ranked peer, or a route-family
 * match never stands in for one.
 */
export function isBoundPeerDenial(
  control: ImpactStep,
  probe: ImpactStep,
  steps: readonly ImpactStep[],
): boolean {
  const ch = normalizedPersonaHandle(control.actor.handle),
    ph = normalizedPersonaHandle(probe.actor.handle),
    probeCred = new Set(credentialParts(probe))
  return (
    control.status !== 401 &&
    ch !== null &&
    ph !== null &&
    ch !== ph &&
    !credentialParts(control).some(c => probeCred.has(c)) &&
    // R3-05: a denial recorded after the probe's own write (a 404 after its DELETE) is the write's effect, not a peer
    // boundary; it must precede a mutating probe in host order (C60-S6F: `controlPrecedesProbe`).
    // c60-dcb4c49ebf: only a provable read probe skips the ordering (an `unknown` effect may have written).
    (!stepMayMutate(probe) || controlPrecedesProbe(control, probe, steps)) &&
    deniedControlTenantCompatible(control, probe) &&
    peerRanksAtLeastProbe(control, probe, steps) &&
    boundToClaimStep(probe, control)
  )
}

/**
 * C60-C6BA79EDA0: a peer's denial bounds the probe only when the peer ranks at least as the probe principal
 * (`comparePrivilege`: equal or above). A lower-ranked peer's denial is a role gate the probe may legitimately pass,
 * and a missing, incomparable, or transcript-contradicted (ORACLE-SHAPE-10) rank orders nothing (fail closed).
 */
function peerRanksAtLeastProbe(
  control: ImpactStep,
  probe: ImpactStep,
  steps: readonly ImpactStep[],
): boolean {
  // ORACLE-SHAPE-10 over the same primitive: a ladder orders nothing once any two principals attested on it are
  // incomparable (one label or handle at two tiers), so either side's ladder must be pairwise consistent transcript-wide.
  const actors = [...steps, control, probe].map(step => step.actor)
  for (const ladder of new Set([control, probe].map(step => step.actor.attestedTier?.ladder))) {
    if (ladder === undefined) continue
    const onLadder = actors.filter(a => a.attestedTier?.ladder === ladder)
    if (onLadder.some(a => onLadder.some(b => comparePrivilege(a, b) === 'incomparable')))
      return false
  }
  const order = comparePrivilege(control.actor, probe.actor)
  return order === 'equal' || order === 'above'
}

/**
 * Host-derived cross-tenant deletion target tenant (zero worker scalars). BH48: both the foreign tenant's pre-delete 2xx
 * read and its post-delete 404/410 read must address the deleted object itself (`exactResourceKey`); a 404 on that id
 * after a read of an unrelated record is tenant isolation, not a removed victim object.
 */
export function deriveHostObservedDeletionTenant(
  steps: readonly ImpactStep[],
  mutatingProbe: ImpactStep | undefined,
): string | null {
  if (!mutatingProbe || mutatingProbe.method.toUpperCase() !== 'DELETE') return null
  const probeTenant = mutatingProbe.actor.tenant?.trim().toLowerCase() ?? null
  if (!probeTenant) return null
  const probeIdx = steps.indexOf(mutatingProbe)
  if (probeIdx < 0) return null
  const object = exactResourceKey(mutatingProbe)
  const objectRead = (s: ImpactStep): boolean =>
    s.arm === 'control' && stepReadsState(s) && exactResourceKey(s) === object
  const tenantOf = (s: ImpactStep): string | null => s.actor.tenant?.trim().toLowerCase() || null
  const afterTombstone = steps
    .slice(probeIdx + 1)
    .find(
      s =>
        objectRead(s) &&
        (s.status === 404 || s.status === 410) &&
        tenantOf(s) !== null &&
        tenantOf(s) !== probeTenant,
    )
  const foreignTenant = afterTombstone ? tenantOf(afterTombstone) : null
  if (!foreignTenant) return null
  const hasBefore = steps
    .slice(0, probeIdx)
    .some(s => objectRead(s) && is2xxStep(s.status) && tenantOf(s) === foreignTenant)
  return hasBefore ? foreignTenant : null
}

/** RFC 9110 15.3.7: a `206 Partial Content` slice never proves a value absent from the whole representation. */
const HTTP_PARTIAL_CONTENT = 206

/** The text a step recorded for its response: the wire body, else the host's parsed reading, else `null` (none kept). */
const servedText = (s: ImpactStep): string | null => {
  if (typeof s.body === 'string') return s.body
  return s.json === undefined || s.json === null ? null : JSON.stringify(s.json)
}

/**
 * The step's served text when it is the whole, non-empty body, else `null`. Only such a body can witness that a value
 * was NOT served: a missing, empty, partial or cut one (broker cut mark, or a declared length it does not match, by the
 * one response framer) says nothing about the bytes nobody observed. A parsed-only record kept no wire bytes to count,
 * so only a cut mark or a malformed declared length voids it.
 */
function wholeServedText(s: ImpactStep): string | null {
  const text = servedText(s)
  if (text === null || text.trim() === '') return null
  if (s.status === null || s.status === HTTP_PARTIAL_CONTENT) return null
  const responseHeaders = Object.entries(s.responseHeaders ?? {})
  if (typeof s.body !== 'string')
    return carriesBrokerCutMark(s.responseHeaders) || declaredBodyBytes(responseHeaders) === -1
      ? null
      : text
  const frame = {
    method: s.method.toUpperCase(),
    status: s.status,
    target: s.pathAndQuery ?? s.route ?? '/',
    requestHeaders: Object.entries(s.requestHeaders ?? {}),
    responseHeaders,
  }
  const framed = frameResponseWireBody(text, undefined, frame, false)
  const whole = framed.kind === 'raw_wire' && assessEnvelopeCompleteness(framed).kind === 'complete'
  return whole ? text : null
}

/**
 * Host-derived required role strictly from host-recorded transcript steps (zero worker `requiredRole` scalars). C-BIND-2C:
 * the higher-role 2xx control must be bound to the disclosing probe's exact object and operation (`bindEvidence`), never
 * merely share its route template (another object or another GraphQL operation on the same path is no role witness).
 * A probe reading its own host-attested record (the caller's `probeOwnsServedRecord`, proof-kernel publicness) never
 * derives one. The control must have been served a whole body (`wholeServedText`): an unobserved one masks nothing.
 */
export function deriveHostObservedRequiredRole(
  steps: readonly ImpactStep[],
  impactClass: ImpactClass | undefined,
  mutatingProbe: ImpactStep | undefined,
  routeOfStep: (step: ImpactStep) => string,
  probeOwnsServedRecord: (probe: ImpactStep, steps: readonly ImpactStep[]) => boolean,
): RoleName | null {
  if (impactClass === 'disclosure' && !mutatingProbe) {
    const okProbes = steps.filter(
      s => s.arm === 'probe' && is2xxStep(s.status) && s.actor.handle !== null,
    )
    const controls = steps.filter(s => s.arm === 'control')
    const withholdsAll = (c: ImpactStep, secrets: readonly RegExp[]): boolean => {
      const text = wholeServedText(c)
      return text !== null && secrets.every(re => !re.test(text))
    }
    for (const p of okProbes) {
      const pRank = HOST_ROLE_RANK[(p.actor.role ?? '').toLowerCase()] ?? 0
      if (pRank <= 0) continue
      // c60-98be1d96f8: a host-attested self-read (the served record carries the probe persona's own handle and no
      // other persona's value) is no role boundary: a higher role served a masked view is display policy, not an
      // entitlement the probe lacks, so it never derives a required role.
      if (probeOwnsServedRecord(p, steps)) continue
      const matched = HOST_DISCLOSURE_SECRET_REGEXES.filter(re => re.test(servedText(p) ?? ''))
      if (matched.length === 0) continue
      const pRoute = routeOfStep(p)
      const higherSameRouteCtrl = controls.find(
        c =>
          is2xxStep(c.status) &&
          routeOfStep(c) === pRoute &&
          boundToClaimStep(p, c) &&
          (HOST_ROLE_RANK[(c.actor.role ?? '').toLowerCase()] ?? 0) > pRank &&
          withholdsAll(c, matched),
      )
      if (higherSameRouteCtrl?.actor.role)
        return higherSameRouteCtrl.actor.role.toLowerCase() as RoleName
    }
  }
  return null
}
