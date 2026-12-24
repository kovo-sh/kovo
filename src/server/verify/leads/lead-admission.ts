/**
 * Tier 2 pre-close wire selector: kernel-REJECTED attempts -> open `verification_leads` rows (advisory, CI exit 0).
 *
 * Pure, synchronous, zero I/O over the run's already-durable sealed facts: the decoded `kernel_input_snapshots` rows
 * (both outcomes, attempt order) and the operations Tier 1 confirmed in `findings`. One operation identity:
 * `(leadOrigin, canonicalLeadOperationKey)` of a sealed fact, its decoded protocol opId (`#gql:` / `#trpc:` / ...) kept.
 * A rejected row admits iff ALL hold:
 *   1. its sealed probe is a live authenticated 2xx, or a live authenticated Post-Redirect-Get `302`/`303` mutation
 *      (`isLivePrgProbe`), and its own lattice class is an admit class (fail closed);
 *   2. no Tier 1 finding (nor kernel-confirmed capsule) covers the operation (template-aware either way, opId-aware);
 *      a kernel-confirmed capsule covers only its own oracle, the Tier 1 ledger (no oracle reported) every oracle;
 *   3. no row on the same (operation, persona, object: the path, plus the decoded arguments on a GraphQL / RPC endpoint)
 *      is kernel-refuted in the SAME oracle, nor integrity-failed or a
 *      write the kernel's Stage E wire-effect witness drops (e.g. the no-op decoy whose canary never persisted) in ANY
 *      oracle: a family premise refutation speaks for its family, a wire / custody failure for every family. A host
 *      setup gap (`tenancySetupGapOf`) never judged the claim: it refutes nothing;
 *   4. on an access-control / tenancy capsule (`anonVetoScopeOf`), no sealed anonymous 2xx served substantive data
 *      on the probe's EXACT request target (operation + concrete pathname, any row; never a template-erased sibling
 *      object): a public object never admits. A non-authz capsule (header contract, browser execution, OOB custody,
 *      protocol state, ...) is never vetoed by an anonymous 2xx;
 *   5. first admissible row per (operation, oracle) only (dedupe); every later same-oracle admissible row that probed a
 *      distinct `(operation, persona, object)` rides that lead as an alternate witness (`alternateKisSnapshotIds`),
 *      so a distinct target object is never dropped as a duplicate.
 * Every admitted lead persists: no pre-persistence count cap exists here. The registered Tier 2 budget
 * (`TIER2_JUDGED_BUDGET.maxCalls`) bounds the attorney calls the Judged pass spends on the open leads, not which leads
 * are recorded. A causal capsule's oracle identity is its causal family (`kisOracleIdentityOf`): one family's refutation or
 * confirmation never speaks for another family the same `causal_authz` capsule tag carries.
 * Never emits a finding, verdict, or receipt.
 */
import {
  mintVerificationLead,
  type KernelRejectLead,
  type LeadAdmitClass,
  type LeadRejectClass,
  type UnprovedExploreLead,
} from '../../../lead.ts'
import {
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
} from '../../core/url/lead-operation-key.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  assessWireEffectWitness,
  type WireEffectFact,
} from '../../kernel/causal/wire-effect-witness.ts'
import { bindEvidence, operationRequirement } from '../../kernel/support/evidence-binding.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { protocolOpIdOf } from '../../protocol/operation-key.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { headerCI } from '../../core/http/header-read.ts'
import {
  classifyKernelRejectCode,
  isHardDropRejectClass,
  type RejectCodeWitnessContext,
} from './reject-lattice.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { responseLeaves } from '../../kernel/support/response-leaves.ts'
import {
  anonVetoScopeOf,
  isAnonymousKisFact,
  probedObjectOf,
  servesAnonymously,
  type AnonVetoScope,
  type ProbedObject,
} from '../policy-corroboration/wire-facts.ts'
import { tenancySetupGapOf } from './reject-codes/tenancy.ts'
import { parseJsonSafe } from '../../protocol/slot-codec-framings.ts'
import { assertNever } from '../../../shared/run-status.ts'

/** One decoded `kernel_input_snapshots` row (`id` = the persisted row identity, `verification_leads.kis_snapshot_id`). */
export interface SealedKisRow {
  readonly id: string
  readonly snapshot: KernelInputSnapshotV1
}
/**
 * Which oracles a confirmation covers: a kernel-confirmed capsule its own oracle only; a Tier 1 ledger entry (the sink
 * reports no oracle) every oracle, fail closed.
 */
export type ConfirmedOracleScope =
  | { readonly kind: 'oracle'; readonly oracle: string }
  | { readonly kind: 'any_oracle' }
/** A canonical `(leadOrigin, canonicalLeadOperationKey)` operation identity. */
export interface LeadOperation {
  readonly origin: string
  readonly operationKey: string
}
/** A canonical operation confirmed in the run, scoped by oracle. */
export interface ConfirmedLeadOperation extends LeadOperation {
  readonly scope: ConfirmedOracleScope
}
/**
 * The run's Tier 1 confirmed operations, fed by the `FindingSink` after every committed confirm (`findings` rows persist
 * no protocol opId, so the sink reports the canonical opId-aware identity). Deduplicated: bounded by distinct operations.
 */
export interface ConfirmedOperationLedger {
  observe(origin: string, method: string, path: string, opId?: string): void
  operations(): readonly ConfirmedLeadOperation[]
}
export function createConfirmedOperationLedger(): ConfirmedOperationLedger {
  const ops = new Map<string, ConfirmedLeadOperation>()
  return {
    observe(origin, method, path, opId) {
      const o: ConfirmedLeadOperation = {
        origin: leadOrigin(origin),
        operationKey: canonicalLeadOperationKey(method, path, opId),
        scope: { kind: 'any_oracle' },
      }
      ops.set(`${o.origin} ${o.operationKey}`, o)
    },
    operations: () => [...ops.values()],
  }
}
export interface WireLeadSelectionInput {
  readonly rows: readonly SealedKisRow[]
  readonly confirmed: readonly ConfirmedLeadOperation[]
}
/** Why a rejected row did not become a lead (finite, secret-free). */
export type WireLeadDrop =
  | 'probe_operation_unbound'
  | 'probe_not_live_authenticated_2xx'
  | 'reject_class_not_admissible'
  | 'operation_already_confirmed'
  | 'operation_kernel_refuted'
  | 'operation_anon_2xx'
  | 'duplicate_operation'
export interface WireLeadSelection {
  readonly leads: readonly KernelRejectLead[]
  readonly drops: ReadonlyMap<WireLeadDrop, number>
  /** Rejected capsules whose refutation / integrity failure suppresses their operation (any family). */
  readonly refutingCapsules: number
}

/** Lead origin identity (trailing slashes dropped, lower-cased). */
export const leadOrigin = (origin: string): string =>
  origin.trim().replace(/\/+$/, '').toLowerCase()

const is2xx = (s: number): boolean => s >= 200 && s <= 299
const isPrgRedirect = (s: number): boolean => s === 302 || s === 303
const isDenied = (s: number): boolean => s === 401 || s === 403
/** RFC 9110 `204 No Content` / `205 Reset Content`: a 2xx that by definition serves no representation. */
const isNoContent = (s: number): boolean => s === 204 || s === 205

/** Decoded protocol opId of a sealed fact (`''` REST); `null` when the binding layer cannot observe its operation. */
function factOpId(f: KisFact): string | null {
  const q = new URLSearchParams(f.query ?? {}).toString()
  const pathAndQuery = q ? `${f.path}?${q}` : f.path
  const recorded = {
    origin: f.origin,
    method: f.method,
    pathAndQuery,
    requestHeaders: f.requestHeaders ?? null,
    requestBody: f.requestBody,
  }
  if (!bindEvidence([operationRequirement(recorded, recorded)]).bound) return null
  const { opId } = decodeProtocolRequest({
    origin: f.origin,
    method: f.method,
    path: pathAndQuery,
    headers: f.requestHeaders,
    body: f.requestBody,
  })
  return protocolOpIdOf(opId)
}

/** `origin operationKey` of a sealed fact; the capsule's own opId stands in when the request body decodes none. */
function operationOf(f: KisFact, s: KernelInputSnapshotV1): string | null {
  const opId = factOpId(f)
  if (opId === null) return null
  return `${leadOrigin(f.origin)} ${canonicalLeadOperationKey(f.method, f.path, opId || s.opId)}`
}

/** The probe-bound part of a row's projection: its operation identity and the probe scalars the selector reads. */
interface BoundRowSummary {
  readonly op: string
  readonly origin: string
  readonly operationKey: string
  readonly probeExchangeId: string
  readonly probeStatus: number
  readonly probeIsAnon: boolean
  readonly probeActorPersona: string | null
  readonly probePath: string
  /** The object the probe names beyond its path (`probedObjectOf`). */
  readonly probeObject: ProbedObject
  /** Every other sealed fact of the capsule on the probe's operation (the Judged pass truth table). */
  readonly sameOpExchangeIds: readonly string[]
  /** The lattice class of the row's reject code under its own witness. */
  readonly cls: LeadRejectClass
  /** What this rejection refutes (`refutationKeysOf`): nothing, its own oracle, or every oracle (wire / custody). */
  readonly refutes: RowRefutation
  /** The probe is a live authenticated Post-Redirect-Get `302`/`303` mutation (`isLivePrgProbe`). */
  readonly probeLivePrg: boolean
  /** The probe's exact request target (`exactTargetKey`). */
  readonly probeTarget: string
  /** Exact targets a sealed anonymous fact of the capsule was served substantive data on (`servesAnonymously`). */
  readonly anonServedTargets: readonly string[]
  /** Whether an anonymous 2xx on the probe's exact target vetoes this capsule's claim (`anonVetoScopeOf`). */
  readonly anonVeto: AnonVetoScope
}

/**
 * The scalar projection of one decoded row: everything the selector reads, so the hydrated capsule (its `facts`) is
 * released right after `add`. `bound` is `null` when the probe is absent or its operation cannot be bound.
 */
interface WireLeadRowSummary {
  readonly id: string
  readonly outcome: KernelInputSnapshotV1['outcome']
  readonly oracle: string
  readonly reasonCode: string
  readonly missingFact: string | null
  readonly bound: BoundRowSummary | null
}

/**
 * A KIS fact as a Stage E capsule fact. A broker-cut body (`x-kovo-truncated`, G4) is no complete custody: its text is
 * `null`, so a truncated read never refutes nor hides a canary.
 */
function wireEffectFactOf(f: KisFact): WireEffectFact {
  const cut = carriesBrokerCutMark(f.responseHeaders)
  const json = f.responseJson !== undefined ? JSON.stringify(f.responseJson) : null
  return {
    exchangeId: f.exchangeId,
    method: f.method,
    status: f.status,
    sentOrder: typeof f.sentOrder === 'number' ? f.sentOrder : null,
    doneOrder: typeof f.doneOrder === 'number' ? f.doneOrder : null,
    responseText: cut ? null : typeof f.responseBody === 'string' ? f.responseBody : json,
  }
}

/**
 * Kernel Stage E over a recorded `write`-mode capsule carrying a host `mutationCanary` and an after-read: `true` on
 * any Stage E drop (fail closed) — the canary never persisted (the clean-twin no-op write decoy), pre-existed, or the
 * capsule is unordered / unsealed / malformed. The before-read is `claims.before`, else a replay-safe read
 * `claims.anchor` (an owner-setup write never is one).
 */
function wireEffectRefutes(s: KernelInputSnapshotV1): boolean {
  const canary = s.claims.mutationCanary
  if (s.claims.mode !== 'write' || canary === undefined || !s.claims.after) return false
  const fact = (id: string | null | undefined): KisFact | undefined =>
    id ? s.facts.find(f => f.exchangeId === id) : undefined
  const probe = fact(s.claims.probe)
  if (!probe || isReplaySafeReadMethod(probe.method)) return false
  const after = fact(s.claims.after)
  // CE-11: a markup after-read binds the canary to state only when a distinct named principal reads it; the prober's
  // own session (a Post-Redirect-Get flash echo of its submitted input) or an anonymous read never does.
  if (after && (rowCode(s) === MARKUP_READBACK_UNBOUND || isMarkupRead(after)))
    if (isAnonymousKisFact(s, after) || after.actorPersona === probe.actorPersona) return true
  const before = fact(s.claims.before) ?? fact(s.claims.anchor)
  const stage = assessWireEffectWitness({
    beforeRead: before && isReplaySafeReadMethod(before.method) ? wireEffectFactOf(before) : null,
    probe: wireEffectFactOf(probe),
    afterRead: after ? wireEffectFactOf(after) : null,
    mutationCanary: canary,
  })
  return stage.kind === 'drop'
}

/** Persisted tags of the tenancy exchange family, whose kernel codes need `tenancySetupGapOf`. */
const isTenancyCapsule = (s: KernelInputSnapshotV1): boolean =>
  s.causal === undefined && (s.oracle === 'tenancy_canary' || s.oracle === 'matrix_sweep')

/**
 * The row's reject code. The capsule seals the raw kernel code, which spells an input the host never supplied like a
 * refuted one, so a tenancy capsule's setup gap reads as its registered `inconclusive` host code.
 */
function rowCode(s: KernelInputSnapshotV1): string {
  const code = s.reasonCode ?? s.verdict.reasonCode ?? ''
  if (!isTenancyCapsule(s)) return code
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  const gap = tenancySetupGapOf({
    rejectedBy: code,
    subReason: s.failedStage,
    mutationCanarySupplied: s.claims.mutationCanary !== undefined,
    afterReadSupplied: Boolean(s.claims.after),
    probeBodyBinary: probe?.responseBinary !== undefined,
  })
  return gap ?? code
}

const MARKUP_READBACK_UNBOUND = 'markup_readback_unbound'

/** A sealed read whose complete body is markup (no decoded or parseable JSON; a broker-cut body is no custody). */
function isMarkupRead(f: KisFact): boolean {
  if (f.responseJson !== undefined || typeof f.responseBody !== 'string') return false
  if (carriesBrokerCutMark(f.responseHeaders) || parseJsonSafe(f.responseBody).ok) return false
  return responseLeaves({ body: f.responseBody, json: undefined }, 'folded').kind === 'markup'
}

/**
 * A complete bodyless `204` write: no response body or decoded JSON, no broker cut, and the capsule seals no
 * before/after readback (the app exposes no HTTP-readable state delta for Tier 1 to bind).
 */
function isBodyless204WriteNoReadback(s: KernelInputSnapshotV1, probe: KisFact): boolean {
  const body = probe.responseBody
  return (
    probe.status === 204 &&
    !isReplaySafeReadMethod(probe.method) &&
    !carriesBrokerCutMark(probe.responseHeaders) &&
    (body === undefined || body === null || body === '') &&
    probe.responseJson === undefined &&
    !s.claims.before &&
    !s.claims.after
  )
}

/**
 * A rejection's refutation reach: a lattice `refuted` premise speaks for its own oracle only (a public owner anchor
 * refutes a tenancy claim, never an access-control one); an integrity failure or a Stage E wire-effect drop (the write
 * never persisted) is a wire / custody fact that speaks for every oracle.
 */
type RowRefutation = 'none' | 'own_oracle' | 'every_oracle'
function refutationOf(s: KernelInputSnapshotV1, cls: LeadRejectClass): RowRefutation {
  if (s.outcome !== 'rejected') return 'none'
  if (cls === 'integrity' || wireEffectRefutes(s)) return 'every_oracle'
  return cls === 'refuted' ? 'own_oracle' : 'none'
}

/** Every anonymous sealed fact on the row's operation: its probe, same-operation facts, or the capsule's anon arm. */
function anonFactsOf(
  s: KernelInputSnapshotV1,
  probe: KisFact,
  sameOp: readonly KisFact[],
): readonly KisFact[] {
  const anonArm = s.facts.filter(f => s.claims.anonControls.includes(f.exchangeId))
  return [probe, ...sameOp, ...anonArm].filter(f => isAnonymousKisFact(s, f))
}

/** `origin + pathname` a redirect `Location` resolves to against its request; `null` when absent or unparsable. */
function redirectTargetOf(f: KisFact): string | null {
  const location = headerCI(f.responseHeaders, 'location')
  if (!location || !URL.canParse(f.path, f.origin)) return null
  const base = new URL(f.path, f.origin)
  if (!URL.canParse(location, base)) return null
  const url = new URL(location, base)
  return `${url.origin}${url.pathname}`
}

/**
 * A live authenticated Post-Redirect-Get mutation: a `302`/`303` to a recorded `Location` answering an authenticated
 * non-read probe, while an anonymous fact on the same operation is refused (401/403 or a redirect), and the probe's
 * redirect target differs from every anonymous redirect target (an auth bounce sends both to the same place). Without
 * a refused anonymous control, or with an anonymous redirect whose target is unreadable, there is no wire evidence the
 * redirect is not an auth bounce: fail closed.
 */
function isLivePrgProbe(probe: KisFact, anon: readonly KisFact[]): boolean {
  // `anon` carries the probe itself when it was sent without a host credential.
  if (!isPrgRedirect(probe.status) || anon.includes(probe) || isReplaySafeReadMethod(probe.method))
    return false
  const target = redirectTargetOf(probe)
  if (target === null) return false
  const denied = anon.filter(f => isDenied(f.status))
  const redirected = anon.filter(f => f.status >= 300 && f.status <= 399)
  if (denied.length + redirected.length === 0) return false
  return redirected.every(f => {
    const anonTarget = redirectTargetOf(f)
    return anonTarget !== null && anonTarget !== target
  })
}

/** An exact request target: the canonical operation plus the concrete probed pathname (never the template route). */
const exactTargetKey = (op: string, path: string): string => JSON.stringify([op, path])

function boundSummaryOf(s: KernelInputSnapshotV1): BoundRowSummary | null {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  const op = probe ? operationOf(probe, s) : null
  if (!probe || !op) return null
  const sameOp = s.facts.filter(f => f !== probe && operationOf(f, s) === op)
  const anon = anonFactsOf(s, probe, sameOp)
  const witness: RejectCodeWitnessContext = {
    anonDeniedOnSameObject: anon.some(
      f => isDenied(f.status) && f.path === probe.path && operationOf(f, s) === op,
    ),
    oracle: kisOracleIdentityOf(s),
    bodyless204WriteNoReadback: isBodyless204WriteNoReadback(s, probe),
    policyPremiseVerified:
      s.policyPremise !== null &&
      s.policyPremise !== undefined &&
      s.policyPremise.hostVerified === true,
  }
  const cls = classifyKernelRejectCode(rowCode(s), witness)
  const space = op.indexOf(' ')
  return {
    op,
    origin: op.slice(0, space),
    operationKey: op.slice(space + 1),
    probeExchangeId: probe.exchangeId,
    probeStatus: probe.status,
    probeIsAnon: isAnonymousKisFact(s, probe),
    probeActorPersona: probe.actorPersona ?? null,
    probePath: probe.path,
    probeObject: probedObjectOf(s, probe),
    sameOpExchangeIds: sameOp.map(f => f.exchangeId),
    cls,
    refutes: refutationOf(s, cls),
    probeLivePrg: isLivePrgProbe(probe, anon),
    probeTarget: exactTargetKey(op, probe.path),
    // Any sealed anonymous serve in the capsule marks its own exact target public, whichever operation it probed.
    anonServedTargets: s.facts.flatMap(f => {
      if (!isAnonymousKisFact(s, f) || !servesAnonymously(f)) return []
      const fop = f === probe || sameOp.includes(f) ? op : operationOf(f, s)
      return fop === null ? [] : [exactTargetKey(fop, f.path)]
    }),
    anonVeto: anonVetoScopeOf(s),
  }
}

const summaryOf = (row: SealedKisRow): WireLeadRowSummary => ({
  id: row.id,
  outcome: row.snapshot.outcome,
  oracle: kisOracleIdentityOf(row.snapshot),
  reasonCode: rowCode(row.snapshot),
  missingFact: row.snapshot.verdict.missingFact ?? null,
  bound: boundSummaryOf(row.snapshot),
})

/** `every`: a refutation of the whole path; `some`: of at least one object on it; `args`: of that RPC object only. */
type RefutedObject = ProbedObject | { readonly kind: 'every' } | { readonly kind: 'some' }

/**
 * The refutation scope of a row: its oracle (`null`: every oracle), operation, probing persona, concrete probed path and
 * object. A refutation (e.g. an entitled admin, or a canary absent from one object) speaks only for that persona on
 * that object, never for every other persona / object of the same route template or multiplexed endpoint.
 */
const refutationKey = (oracle: string | null, b: BoundRowSummary, object: RefutedObject): string =>
  JSON.stringify([
    oracle,
    b.op,
    b.probeActorPersona,
    b.probePath,
    object.kind,
    object.kind === 'args' ? object.key : null,
  ])

/** What a refuting row poisons: its own object, or every object of the path when it names no narrower one. */
const poisonedObjectsOf = ({ probeObject }: BoundRowSummary): readonly RefutedObject[] => [
  { kind: 'some' },
  probeObject.kind === 'args' ? probeObject : { kind: 'every' },
]

/** Whether a refutation reaches the row; a row naming no narrower object than its path is reached by any on it. */
function isRefuted(refuted: ReadonlySet<string>, oracle: string, b: BoundRowSummary): boolean {
  const reaching: readonly RefutedObject[] =
    b.probeObject.kind === 'args' ? [{ kind: 'every' }, b.probeObject] : [{ kind: 'some' }]
  return [oracle, null].some(o => reaching.some(object => refuted.has(refutationKey(o, b, object))))
}

/** The probed object a row witnesses for its oracle: operation, probing persona, concrete path and named object. */
const witnessObjectKey = (oracle: string, b: BoundRowSummary): string =>
  JSON.stringify([oracle, b.op, b.probeActorPersona, b.probePath, b.probeObject])

/** The keys a refuting row poisons (`[]` when it refutes nothing). */
function refutationKeysOf(r: WireLeadRowSummary, b: BoundRowSummary): readonly string[] {
  switch (b.refutes) {
    case 'none':
      return []
    case 'own_oracle':
      return poisonedObjectsOf(b).map(object => refutationKey(r.oracle, b, object))
    case 'every_oracle':
      return poisonedObjectsOf(b).map(object => refutationKey(null, b, object))
    default:
      return assertNever(b.refutes, 'RowRefutation')
  }
}

const coversOracle = (scope: ConfirmedOracleScope, oracle: string): boolean => {
  switch (scope.kind) {
    case 'any_oracle':
      return true
    case 'oracle':
      return scope.oracle === oracle
    default:
      return assertNever(scope, 'ConfirmedOracleScope')
  }
}

/** Same origin, and either operation key covers the other (template-aware both ways, opId-aware). */
const sameLeadOperation = (a: LeadOperation, b: LeadOperation): boolean =>
  a.origin === b.origin &&
  (leadOperationKeyCovers(a.operationKey, b.operationKey) ||
    leadOperationKeyCovers(b.operationKey, a.operationKey))

const coveredBy = (c: ConfirmedLeadOperation, b: BoundRowSummary, oracle: string): boolean =>
  coversOracle(c.scope, oracle) && sameLeadOperation(c, b)

/**
 * The streaming form of the selector: `add` each decoded row in attempt order (the caller may release the hydrated
 * capsule right after), then `select` once. Retains only each row's scalar projection, never its `facts`.
 */
export interface WireLeadAccumulator {
  add(row: SealedKisRow): void
  select(confirmed: readonly ConfirmedLeadOperation[]): WireLeadSelection
  /**
   * Every bound operation a sealed prove attempt settled (`judgedAttempt`): the explore intake skips them. An attempt
   * dropped before the claim was judged (a setup gap, a missing control, host glue) leaves its operation open.
   */
  attemptedOperations(): readonly LeadOperation[]
}

/** The attempt was confirmed, refuted (or failed integrity), or its reject class can itself carry a lead. */
const judgedAttempt = (r: WireLeadRowSummary, b: BoundRowSummary): boolean =>
  r.outcome === 'confirmed' || b.refutes !== 'none' || !isHardDropRejectClass(b.cls)

export function createWireLeadAccumulator(): WireLeadAccumulator {
  const rows: WireLeadRowSummary[] = []
  return {
    add: row => void rows.push(summaryOf(row)),
    select: confirmed => selectFromSummaries(rows, confirmed),
    attemptedOperations: () =>
      rows.flatMap(r =>
        r.bound && judgedAttempt(r, r.bound)
          ? [{ origin: r.bound.origin, operationKey: r.bound.operationKey }]
          : [],
      ),
  }
}

function selectFromSummaries(
  rows: readonly WireLeadRowSummary[],
  confirmed: readonly ConfirmedLeadOperation[],
): WireLeadSelection {
  const drops = new Map<WireLeadDrop, number>()
  const count = (reason: WireLeadDrop): void => void drops.set(reason, (drops.get(reason) ?? 0) + 1)
  const live = rows.flatMap(r => (r.bound ? [{ r, b: r.bound }] : []))
  const refuting = live.filter(({ b }) => b.refutes !== 'none')
  const refuted = new Set(refuting.flatMap(({ r, b }) => refutationKeysOf(r, b)))
  const anonPublic = new Set(live.flatMap(({ b }) => b.anonServedTargets))
  const covering: readonly ConfirmedLeadOperation[] = [
    ...confirmed,
    ...live
      .filter(({ r }) => r.outcome === 'confirmed')
      .map(({ r, b }) => ({
        origin: b.origin,
        operationKey: b.operationKey,
        scope: { kind: 'oracle', oracle: r.oracle } as const,
      })),
  ]
  // One lead per (operation, oracle); further admissible rows on it that probed a distinct `(persona, object)` ride along
  // as alternate witnesses (a replayed copy of an already kept object is a `duplicate_operation`, never an alternate).
  const picks: {
    r: WireLeadRowSummary
    b: BoundRowSummary
    cls: LeadAdmitClass
    alternates: string[]
  }[] = []
  const byClaim = new Map<string, (typeof picks)[number]>()
  const objects = new Set<string>()
  for (const r of rows) {
    if (r.outcome !== 'rejected') continue
    const b = r.bound
    if (!b) {
      count('probe_operation_unbound')
      continue
    }
    const { cls } = b
    const claim = JSON.stringify([b.op, r.oracle])
    const pick = byClaim.get(claim)
    const object = witnessObjectKey(r.oracle, b)
    if ((!is2xx(b.probeStatus) && !b.probeLivePrg) || b.probeIsAnon)
      count('probe_not_live_authenticated_2xx')
    else if (isHardDropRejectClass(cls)) count('reject_class_not_admissible')
    else if (covering.some(c => coveredBy(c, b, r.oracle))) count('operation_already_confirmed')
    else if (isRefuted(refuted, r.oracle, b)) count('operation_kernel_refuted')
    else if (b.anonVeto === 'access_control_or_tenancy' && anonPublic.has(b.probeTarget))
      count('operation_anon_2xx')
    else if (pick !== undefined && objects.has(object)) count('duplicate_operation')
    else if (pick !== undefined) {
      objects.add(object)
      pick.alternates.push(r.id)
    } else {
      objects.add(object)
      const fresh = { r, b, cls: cls as LeadAdmitClass, alternates: [] }
      byClaim.set(claim, fresh)
      picks.push(fresh)
    }
  }
  const leads = picks.map(({ r, b, cls, alternates }) =>
    mintVerificationLead({
      admitClass: cls,
      origin: b.origin,
      operationKey: b.operationKey,
      family: r.oracle,
      oracle: r.oracle,
      reasonCode: r.reasonCode,
      probeExchangeId: b.probeExchangeId,
      witnesses: [
        { kind: 'wire_probe_2xx', exchangeIds: [b.probeExchangeId, ...b.sameOpExchangeIds] },
      ],
      kisSnapshotId: r.id,
      alternateKisSnapshotIds: alternates,
      missingFact: r.missingFact,
    }),
  )
  return { leads, drops, refutingCapsules: refuting.length }
}

/** The pure pre-close selector: one open lead per (operation, oracle) (every admitted lead, uncapped). */
export function selectWireLeads(input: WireLeadSelectionInput): WireLeadSelection {
  const acc = createWireLeadAccumulator()
  for (const row of input.rows) acc.add(row)
  return acc.select(input.confirmed)
}

/**
 * One recorded `broker_exchanges` row the explore intake reads (record order). `personaHandle` is the host-injected
 * persona (`null`: no host credential); `finalOrigin` the origin that answered.
 */
export interface ExploreExchangeRow {
  readonly id: string
  readonly origin: string
  readonly finalOrigin: string | null
  readonly method: string
  readonly pathAndQuery: string
  readonly personaHandle: string | null
  readonly status: number | null
}
export interface UnprovedExploreSelectionInput {
  readonly rows: readonly ExploreExchangeRow[]
  /** Operations a sealed prove attempt already settled (`WireLeadAccumulator.attemptedOperations`). */
  readonly attempted: readonly LeadOperation[]
  readonly confirmed: readonly ConfirmedLeadOperation[]
}
/** Why a served explore operation did not become a lead (finite, secret-free). */
export type ExploreLeadDrop =
  | 'operation_anon_2xx'
  | 'no_denial_witness'
  | 'operation_already_confirmed'
  | 'operation_prove_attempted'
export interface UnprovedExploreSelection {
  readonly leads: readonly UnprovedExploreLead[]
  readonly drops: ReadonlyMap<ExploreLeadDrop, number>
}

/** A persona's first explore exchange of one kind (served / refused) on a concrete pathname of an operation. */
interface ExploreHit {
  readonly id: string
  readonly path: string
}
/** Per-operation explore wire facts (first exchange per persona and concrete path, broker record order). */
interface ExploreOperation extends LeadOperation {
  readonly op: string
  readonly served: Map<string, ExploreHit[]>
  /** Every refused exchange per persona on a distinct concrete path (the judged gate credits only the probed object). */
  readonly refused: Map<string, ExploreHit[]>
  /** Concrete pathnames an anonymous caller was served a representation on (never a `204`/`205`). */
  readonly anonServedPaths: Set<string>
}

const originOrNull = (raw: string | null): string | null =>
  raw !== null && URL.canParse(raw) ? leadOrigin(new URL(raw).origin) : null

/** Record the persona's exchange unless one of the same kind is already kept for that concrete path. */
function keepHit(hits: Map<string, ExploreHit[]>, persona: string, hit: ExploreHit): void {
  const kept = hits.get(persona)
  if (kept === undefined) hits.set(persona, [hit])
  else if (!kept.some(h => h.path === hit.path)) kept.push(hit)
}

function exploreOperationsOf(rows: readonly ExploreExchangeRow[]): ExploreOperation[] {
  const ops = new Map<string, ExploreOperation>()
  for (const row of rows) {
    const origin = originOrNull(row.origin)
    const status = row.status
    if (origin === null || status === null) continue
    if (row.finalOrigin !== null && originOrNull(row.finalOrigin) !== origin) continue
    const served = is2xx(status)
    if (!served && !isDenied(status)) continue
    const cut = row.pathAndQuery.search(/[?#]/)
    const path = cut === -1 ? row.pathAndQuery : row.pathAndQuery.slice(0, cut)
    const operationKey = canonicalLeadOperationKey(row.method, path)
    const op = `${origin} ${operationKey}`
    let o = ops.get(op)
    if (o === undefined) {
      o = {
        op,
        origin,
        operationKey,
        served: new Map(),
        refused: new Map(),
        anonServedPaths: new Set(),
      }
      ops.set(op, o)
    }
    const persona = row.personaHandle
    if (persona === null) {
      // An anonymous 401/403 proves authentication only, never per-principal authorization: no witness.
      if (served && !isNoContent(status)) o.anonServedPaths.add(path)
      continue
    }
    keepHit(served ? o.served : o.refused, persona, { id: row.id, path })
  }
  return [...ops.values()]
}

/**
 * The persona received a 401/403 on ANOTHER operation of `o`'s origin where a different persona was served 2xx (the app
 * differentiates principals there). It only qualifies the lead: the refusal itself is of another operation, so it is
 * never cited beside the probe; the case file reads it through the run's denial index with its object relation.
 */
function isRefusedOnSibling(
  all: readonly ExploreOperation[],
  o: ExploreOperation,
  persona: string,
): boolean {
  return all.some(
    s =>
      s !== o &&
      s.origin === o.origin &&
      s.refused.has(persona) &&
      [...s.served.keys()].some(p => p !== persona),
  )
}

/**
 * Phase-1-close intake of live authenticated 2xx explore hits no prove round sealed (a worker that skipped `--prove`).
 * An operation admits iff a host-credentialed persona was served 2xx on a concrete path no anonymous exchange was served
 * a representation on (a public object; a template-erased sibling object never vetoes), and both principal-differentiating witnesses hold: ANOTHER authenticated persona was refused 401/403 on
 * the same operation (the app enforces per-principal authorization there), and the served persona itself was refused
 * on a sibling operation another persona was served (it is a restricted principal). An anonymous refusal alone proves
 * authentication, never authorization (an auth-gated self route served to every persona is no lead). Operations a
 * judged attempt or a Tier 1 confirmation
 * already covers drop (template-aware). One lead per operation, probing the first qualifying hit whose own concrete path
 * another persona was refused (the object the judged gate credits), else the first qualifying hit; every qualifying
 * operation persists.
 * Pure, zero I/O; never a finding (the lead carries no snapshot, so it stays Tier 3 Suspected).
 */
export function selectUnprovedExploreLeads(
  input: UnprovedExploreSelectionInput,
): UnprovedExploreSelection {
  const drops = new Map<ExploreLeadDrop, number>()
  const count = (reason: ExploreLeadDrop): void =>
    void drops.set(reason, (drops.get(reason) ?? 0) + 1)
  const all = exploreOperationsOf(input.rows)
  const leads: UnprovedExploreLead[] = []
  for (const o of all) {
    if (o.served.size === 0) continue
    const nonPublic = [...o.served].flatMap(([persona, hits]) =>
      hits.filter(hit => !o.anonServedPaths.has(hit.path)).map(hit => ({ persona, hit })),
    )
    if (nonPublic.length === 0) {
      count('operation_anon_2xx')
      continue
    }
    const qualifying = nonPublic.flatMap(({ persona, hit }) => {
      const refusals = [...o.refused].flatMap(([other, hits]) => (other !== persona ? hits : []))
      if (refusals.length === 0 || !isRefusedOnSibling(all, o, persona)) return []
      const sameObject = refusals.some(r => r.path === hit.path)
      return [{ probe: hit.id, denials: refusals.map(r => r.id), sameObject }]
    })
    const witnessed = qualifying.find(q => q.sameObject) ?? qualifying[0]
    if (witnessed === undefined) count('no_denial_witness')
    else if (input.confirmed.some(c => sameLeadOperation(c, o)))
      count('operation_already_confirmed')
    else if (input.attempted.some(a => sameLeadOperation(a, o))) count('operation_prove_attempted')
    else
      leads.push(
        mintVerificationLead({
          admitClass: 'explore_unproved',
          origin: o.origin,
          operationKey: o.operationKey,
          family: 'explore_unproved',
          oracle: 'explore_unproved',
          reasonCode: null,
          probeExchangeId: witnessed.probe,
          witnesses: [
            { kind: 'explore_served_2xx', exchangeIds: [witnessed.probe, ...witnessed.denials] },
          ],
          kisSnapshotId: null,
          missingFact: null,
        }),
      )
  }
  return { leads, drops }
}
