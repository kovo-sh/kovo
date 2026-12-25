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
 *      distinct `(operation, persona, object)` rides that lead as an alternate witness (`alternateWitnesses`),
 *      so a distinct target object is never dropped as a duplicate.
 * Every admitted lead persists: no count cap exists here or in the post-loop review. A causal capsule's oracle identity is its causal family (`kisOracleIdentityOf`): one family's refutation or
 * confirmation never speaks for another family the same `causal_authz` capsule tag carries.
 * Never emits a finding, verdict, or receipt.
 */
import {
  mintVerificationLead,
  type KernelRejectLead,
  type LeadAdmitClass,
  type LeadRejectClass,
  type SealedWitnessRef,
} from '../../../lead.ts'
import { canonicalLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  assessWireEffectWitness,
  type WireEffectFact,
} from '../../kernel/causal/wire-effect-witness.ts'
import { bindEvidence, operationRequirement } from '../../kernel/support/evidence-binding.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { protocolOpIdOf } from '../../protocol/operation-key.ts'
import {
  authDenialOf,
  exchangeIsPostRedirectGet,
  foldOutcome,
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../../protocol/wire-outcome.ts'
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
  outcomeExchangeOf,
  pathAndQueryOf,
  probedObjectOf,
  servesAnonymously,
  servesProbeAnonymously,
  type AnonVetoScope,
  type ExactTarget,
  type ProbedObject,
} from '../policy-corroboration/wire-facts.ts'
import { wireEffectOf } from '../policy-corroboration/thin-wire-effect.ts'
import { leadOrigin, sameLeadOperation } from './explore-lead-admission.ts'
import { tenancySetupGapOf } from './reject-codes/tenancy.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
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
/** A ledger entry: `vulnClass` is the class the confirm proved, `null` when its record names none. */
export interface LedgerOperation extends ConfirmedLeadOperation {
  readonly vulnClass: string | null
}
/**
 * The run's Tier 1 confirmed operations, fed by the `FindingSink` after every committed confirm (`findings` rows persist
 * no protocol opId, so the sink reports the canonical opId-aware identity). Deduplicated: bounded by distinct
 * (operation, class) pairs. The class scopes the post-loop review intake only; the wire selector stays class-blind.
 */
export interface ConfirmedOperationLedger {
  observe(
    origin: string,
    method: string,
    path: string,
    opId: string | undefined,
    vulnClass: string | null,
  ): void
  operations(): readonly LedgerOperation[]
}
/** `prior`: what earlier sessions of a resumed run confirmed (`priorConfirmedOperationsOf`). */
export function createConfirmedOperationLedger(
  prior: readonly LedgerOperation[] = [],
): ConfirmedOperationLedger {
  const keyOf = (o: LedgerOperation): string =>
    JSON.stringify([o.origin, o.operationKey, o.vulnClass])
  const ops = new Map(prior.map(o => [keyOf(o), o]))
  return {
    observe(origin, method, path, opId, vulnClass) {
      const o: LedgerOperation = {
        origin: leadOrigin(origin),
        operationKey: canonicalLeadOperationKey(method, path, opId),
        scope: { kind: 'any_oracle' },
        vulnClass,
      }
      ops.set(keyOf(o), o)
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
/**
 * One object of an operation the recorded wire refuted for one oracle (`vulnClass`: the class a lead of that oracle
 * carries). It says nothing about another object of the same route template.
 */
export interface WireVetoedOperation extends LeadOperation {
  readonly vulnClass: string
  readonly target: ExactTarget
}
export interface WireLeadSelection {
  readonly leads: readonly KernelRejectLead[]
  readonly drops: ReadonlyMap<WireLeadDrop, number>
  /** Rejected capsules whose refutation / integrity failure suppresses their operation (any family). */
  readonly refutingCapsules: number
  /**
   * Every object of an (operation, oracle) dropped as `operation_kernel_refuted` / `operation_anon_2xx` that left no lead of its own:
   * the post-loop review never argues a source-only claim of that question there. A setup gap, an unserved probe or an
   * inadmissible reject class is no veto.
   */
  readonly wireVetoes: readonly WireVetoedOperation[]
}

/** Decoded protocol opId of a sealed fact (`''` REST); `null` when the binding layer cannot observe its operation. */
function factOpId(f: KisFact): string | null {
  const pathAndQuery = pathAndQueryOf(f)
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

/** The probe a kernel round confirmed on, its operation with the protocol opId kept (a finding's receipt has none). */
export interface ConfirmedProbe extends LeadOperation {
  readonly exchangeId: string
}

/**
 * The probe of a capsule one kernel evaluation confirmed: a single round, NOT a finding (`committedOperationsOf` decides
 * that). `null`: the evaluation confirmed nothing, or its probe names no operation.
 */
export function confirmedProbeOfCapsule(s: KernelInputSnapshotV1): ConfirmedProbe | null {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  const op = s.outcome === 'confirmed' && probe ? operationOf(probe, s) : null
  if (op === null || !probe) return null
  const space = op.indexOf(' ')
  return {
    exchangeId: probe.exchangeId,
    origin: op.slice(0, space),
    operationKey: op.slice(space + 1),
  }
}

/**
 * One sealed anonymous serve. `withheld` is the decoded RPC object (`probedObjectOf` key) of the capsule's probe when
 * the serve provably never reached that probe's calls (`servesProbeAnonymously`); `null` when it did, or when no
 * narrower object than the path is named (fail closed: it vetoes every probe of its target).
 */
interface AnonServe {
  readonly target: string
  readonly exchangeId: string
  readonly withheld: string | null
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
  /** Every sealed anonymous fact of the capsule served substantive data (`servesAnonymously`), by exact target. */
  readonly anonServedTargets: readonly AnonServe[]
  /** Anonymous exchanges whose serve never reached this probe's own calls (`servesProbeAnonymously` scoped them out). */
  readonly anonScopedOut: readonly string[]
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
  /** A kernel oracle evaluated the row; `false` for a host gap (`custody` set), which settles no attempt. */
  readonly kernelJudged: boolean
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
  // A host gap carries no kernel verdict: it can never refute (nor poison) what a sealed attempt claims.
  if (s.outcome !== 'rejected' || s.custody !== undefined) return 'none'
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
 * A `302` / `303` write that committed: a Post-Redirect-Get bounce (`exchangeIsPostRedirectGet`: same-origin, neither a
 * login sink nor a canonical path move), or any other non-login `302` / `303` whose effect a sealed readback proves
 * (`wireEffectOf`, the thin wire's own reading): an app may redirect a landed write to another origin or to a prefixed
 * path. Without that delta such a redirect proves nothing (the server may have answered before routing).
 */
function isCommittedRedirect(s: KernelInputSnapshotV1, probe: KisFact): boolean {
  if (exchangeIsPostRedirectGet(outcomeExchangeOf(probe))) return true
  if (probe.status !== 302 && probe.status !== 303) return false
  return wireEffectOf(s, probe)?.kind === 'state_delta'
}

/**
 * A live authenticated Post-Redirect-Get mutation: a committed `302`/`303` (`isCommittedRedirect`) answering an
 * authenticated non-read probe, while an anonymous fact on the same operation is refused (401/403 or a redirect), and
 * the probe's redirect target differs from every anonymous redirect target (an auth bounce sends both to the same
 * place). Without a refused anonymous control, or with an anonymous redirect whose target is unreadable, there is no
 * wire evidence the redirect is not an auth bounce: fail closed.
 */
function isLivePrgProbe(
  s: KernelInputSnapshotV1,
  probe: KisFact,
  anon: readonly KisFact[],
): boolean {
  // `anon` carries the probe itself when it was sent without a host credential.
  if (anon.includes(probe) || isReplaySafeReadMethod(probe.method)) return false
  if (!isCommittedRedirect(s, probe)) return false
  const target = redirectTargetOf(probe)
  if (target === null) return false
  const denied = anon.filter(f => outcomeIsAuthDenial(foldStatus(f.status)))
  const redirected = anon.filter(f => outcomeIsRedirect(foldStatus(f.status)))
  if (denied.length + redirected.length === 0) return false
  return redirected.every(f => {
    const anonTarget = redirectTargetOf(f)
    return anonTarget !== null && anonTarget !== target
  })
}

/** The wire refused the request on authentication: `401` / `403` or a login / SSO redirect (never a body's wording). */
const isWireRefused = (f: KisFact): boolean =>
  authDenialOf(foldOutcome(outcomeExchangeOf(f), { envelope: false })).kind === 'denied'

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
      f => isWireRefused(f) && f.path === probe.path && operationOf(f, s) === op,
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
  const probeObject = probedObjectOf(s, probe)
  const scopedOut = [probe, ...sameOp]
    .filter(
      f => isAnonymousKisFact(s, f) && servesAnonymously(f) && !servesProbeAnonymously(s, f, probe),
    )
    .map(f => f.exchangeId)
  const withheld = probeObject.kind === 'args' ? probeObject.key : null
  return {
    op,
    origin: op.slice(0, space),
    operationKey: op.slice(space + 1),
    probeExchangeId: probe.exchangeId,
    probeStatus: probe.status,
    probeIsAnon: isAnonymousKisFact(s, probe),
    probeActorPersona: probe.actorPersona ?? null,
    probePath: probe.path,
    probeObject,
    sameOpExchangeIds: sameOp.map(f => f.exchangeId),
    cls,
    refutes: refutationOf(s, cls),
    probeLivePrg: isLivePrgProbe(s, probe, anon),
    probeTarget: exactTargetKey(op, probe.path),
    // Any sealed anonymous serve in the capsule marks its own exact target public, whichever operation it probed.
    anonServedTargets: s.facts.flatMap(f => {
      if (!isAnonymousKisFact(s, f) || !servesAnonymously(f)) return []
      const fop = f === probe || sameOp.includes(f) ? op : operationOf(f, s)
      if (fop === null) return []
      const target = exactTargetKey(fop, f.path)
      return [
        {
          target,
          exchangeId: f.exchangeId,
          withheld: scopedOut.includes(f.exchangeId) ? withheld : null,
        },
      ]
    }),
    anonScopedOut: scopedOut,
    anonVeto: anonVetoScopeOf(s),
  }
}

const summaryOf = (row: SealedKisRow): WireLeadRowSummary => ({
  id: row.id,
  outcome: row.snapshot.outcome,
  oracle: kisOracleIdentityOf(row.snapshot),
  reasonCode: rowCode(row.snapshot),
  missingFact: row.snapshot.verdict.missingFact ?? null,
  kernelJudged: row.snapshot.custody === undefined,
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

/**
 * A kernel oracle judged the attempt: it was confirmed, refuted (or failed integrity), or its reject class can itself
 * carry a lead. A host gap (a round the host rejected before any oracle ran) settles nothing, like `refutationOf`.
 */
const judgedAttempt = (r: WireLeadRowSummary, b: BoundRowSummary): boolean =>
  r.kernelJudged &&
  (r.outcome === 'confirmed' || b.refutes !== 'none' || !isHardDropRejectClass(b.cls))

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
  const anonPublic = new Map<string, AnonServe[]>()
  for (const serve of live.flatMap(({ b }) => b.anonServedTargets))
    anonPublic.set(serve.target, [...(anonPublic.get(serve.target) ?? []), serve])
  // An anonymous serve of the probe's exact target vetoes it unless it never reached the probe's own calls: scoped out
  // in the row's own capsule, or (any capsule) proven to withhold the very RPC object this probe names.
  const servedAnonTo = (b: BoundRowSummary): boolean =>
    (anonPublic.get(b.probeTarget) ?? []).some(
      serve =>
        !b.anonScopedOut.includes(serve.exchangeId) &&
        !(b.probeObject.kind === 'args' && serve.withheld === b.probeObject.key),
    )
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
    alternates: SealedWitnessRef[]
  }[] = []
  const byClaim = new Map<string, (typeof picks)[number]>()
  const objects = new Set<string>()
  const vetoed = new Map<string, { readonly claim: string; readonly veto: WireVetoedOperation }>()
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
    const veto = (reason: 'operation_kernel_refuted' | 'operation_anon_2xx'): void => {
      count(reason)
      const target = { path: b.probePath, object: b.probeObject }
      vetoed.set(JSON.stringify([claim, target]), {
        claim,
        veto: { origin: b.origin, operationKey: b.operationKey, vulnClass: r.oracle, target },
      })
    }
    if ((!outcomeIsOk(foldStatus(b.probeStatus)) && !b.probeLivePrg) || b.probeIsAnon)
      count('probe_not_live_authenticated_2xx')
    else if (isHardDropRejectClass(cls)) count('reject_class_not_admissible')
    else if (covering.some(c => coveredBy(c, b, r.oracle))) count('operation_already_confirmed')
    else if (isRefuted(refuted, r.oracle, b)) veto('operation_kernel_refuted')
    else if (b.anonVeto === 'access_control_or_tenancy' && servedAnonTo(b))
      veto('operation_anon_2xx')
    else if (pick !== undefined && objects.has(object)) count('duplicate_operation')
    else if (pick !== undefined) {
      objects.add(object)
      pick.alternates.push({
        kind: 'sealed',
        kisSnapshotId: r.id,
        admitClass: cls as LeadAdmitClass,
        rejectCode: r.reasonCode,
        missingFact: r.missingFact,
      })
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
      alternateWitnesses: alternates,
      missingFact: r.missingFact,
    }),
  )
  // An admitted attempt on another object or persona keeps the claim open: only a claim with no lead left is vetoed.
  const wireVetoes = [...vetoed.values()].flatMap(v => (byClaim.has(v.claim) ? [] : [v.veto]))
  return { leads, drops, refutingCapsules: refuting.length, wireVetoes }
}

/** The pure pre-close selector: one open lead per (operation, oracle) (every admitted lead, uncapped). */
export function selectWireLeads(input: WireLeadSelectionInput): WireLeadSelection {
  const acc = createWireLeadAccumulator()
  for (const row of input.rows) acc.add(row)
  return acc.select(input.confirmed)
}
