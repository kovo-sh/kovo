/**
 * Tier 2 pre-close wire selector: kernel-REJECTED attempts -> open `verification_leads` rows (advisory, CI exit 0).
 *
 * Pure, synchronous, zero I/O over the run's already-durable sealed facts: the decoded `kernel_input_snapshots` rows
 * (both outcomes, attempt order) and the operations Tier 1 confirmed in `findings`. One operation identity:
 * `(leadOrigin, canonicalLeadOperationKey)` of a sealed fact, its decoded protocol opId (`#gql:` / `#trpc:` / ...) kept.
 * A rejected row admits iff ALL hold:
 *   1. its sealed probe is a live authenticated 2xx (and its own lattice class is an admit class: fail closed);
 *   2. no Tier 1 finding (nor kernel-confirmed capsule) covers the operation (template-aware either way, opId-aware);
 *   3. no row on the operation is kernel-refuted, integrity-failed, or a write the kernel's Stage E wire-effect witness
 *      drops (e.g. the no-op decoy whose canary never persisted) — any family: one refutation suppresses all;
 *   4. no sealed anonymous 2xx on the operation (any row: a public route never admits);
 *   5. first admissible row per operation only (dedupe);
 *   6. at most `maxLeads` (`TIER2_JUDGED_BUDGET.maxCalls`); the overflow is counted, never silent.
 * Never emits a finding, verdict, or receipt.
 */
import { mintVerificationLead, type LeadAdmitClass, type VerificationLead } from '../../../lead.ts'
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
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { classifyKernelRejectCode, isHardDropRejectClass } from './reject-lattice.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'

/** One decoded `kernel_input_snapshots` row (`id` = the persisted row identity, `verification_leads.kis_snapshot_id`). */
export interface SealedKisRow {
  readonly id: string
  readonly snapshot: KernelInputSnapshotV1
}
/** A canonical `(leadOrigin, canonicalLeadOperationKey)` operation confirmed in the run (family-agnostic). */
export interface ConfirmedLeadOperation {
  readonly origin: string
  readonly operationKey: string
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
      const o = {
        origin: leadOrigin(origin),
        operationKey: canonicalLeadOperationKey(method, path, opId),
      }
      ops.set(`${o.origin} ${o.operationKey}`, o)
    },
    operations: () => [...ops.values()],
  }
}
export interface WireLeadSelectionInput {
  readonly rows: readonly SealedKisRow[]
  readonly confirmed: readonly ConfirmedLeadOperation[]
  readonly maxLeads: number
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
  | 'tier2_budget_exhausted'
export interface WireLeadSelection {
  readonly leads: readonly VerificationLead[]
  readonly drops: ReadonlyMap<WireLeadDrop, number>
  /** Rejected capsules whose refutation / integrity failure suppresses their operation (any family). */
  readonly refutingCapsules: number
}

/** Lead origin identity (trailing slashes dropped, lower-cased). */
export const leadOrigin = (origin: string): string =>
  origin.trim().replace(/\/+$/, '').toLowerCase()

const is2xx = (s: number): boolean => s >= 200 && s <= 299
const isAnon = (f: KisFact): boolean => f.isAnonymous === true || !f.actorPersona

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
  /** Every other sealed fact of the capsule on the probe's operation (the Judged pass truth table). */
  readonly sameOpExchangeIds: readonly string[]
  /** Kernel-refuted / integrity-failed / Stage E dropped rejection: suppresses its refutation scope. */
  readonly suppresses: boolean
  /** A sealed anonymous 2xx on the row's operation (its probe, same-operation facts, or anon arm). */
  readonly anonServed: boolean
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
 * `claims.anchor` (a victim-setup write never is one).
 */
function wireEffectRefutes(s: KernelInputSnapshotV1): boolean {
  const canary = s.claims.mutationCanary
  if (s.claims.mode !== 'write' || canary === undefined || !s.claims.after) return false
  const fact = (id: string | null | undefined): KisFact | undefined =>
    id ? s.facts.find(f => f.exchangeId === id) : undefined
  const probe = fact(s.claims.probe)
  if (!probe || isReplaySafeReadMethod(probe.method)) return false
  const after = fact(s.claims.after)
  const before = fact(s.claims.before) ?? fact(s.claims.anchor)
  const stage = assessWireEffectWitness({
    beforeRead: before && isReplaySafeReadMethod(before.method) ? wireEffectFactOf(before) : null,
    probe: wireEffectFactOf(probe),
    afterRead: after ? wireEffectFactOf(after) : null,
    mutationCanary: canary,
  })
  return stage.kind === 'drop'
}

const rowCode = (s: KernelInputSnapshotV1): string => s.reasonCode ?? s.verdict.reasonCode ?? ''
const suppresses = (s: KernelInputSnapshotV1): boolean => {
  if (s.outcome !== 'rejected') return false
  const cls = classifyKernelRejectCode(rowCode(s))
  return cls === 'refuted' || cls === 'integrity' || wireEffectRefutes(s)
}
/** A sealed anonymous 2xx on the row's operation: its own same-operation facts, or the capsule's anon arm. */
const anonServed = (
  s: KernelInputSnapshotV1,
  probe: KisFact,
  sameOp: readonly KisFact[],
): boolean => {
  const anonArm = s.facts.filter(f => s.claims.anonControls.includes(f.exchangeId))
  return [probe, ...sameOp, ...anonArm].some(f => isAnon(f) && is2xx(f.status))
}

function boundSummaryOf(s: KernelInputSnapshotV1): BoundRowSummary | null {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  const op = probe ? operationOf(probe, s) : null
  if (!probe || !op) return null
  const sameOp = s.facts.filter(f => f !== probe && operationOf(f, s) === op)
  const space = op.indexOf(' ')
  return {
    op,
    origin: op.slice(0, space),
    operationKey: op.slice(space + 1),
    probeExchangeId: probe.exchangeId,
    probeStatus: probe.status,
    probeIsAnon: isAnon(probe),
    probeActorPersona: probe.actorPersona ?? null,
    probePath: probe.path,
    sameOpExchangeIds: sameOp.map(f => f.exchangeId),
    suppresses: suppresses(s),
    anonServed: anonServed(s, probe, sameOp),
  }
}

const summaryOf = (row: SealedKisRow): WireLeadRowSummary => ({
  id: row.id,
  outcome: row.snapshot.outcome,
  oracle: row.snapshot.oracle,
  reasonCode: rowCode(row.snapshot),
  missingFact: row.snapshot.verdict.missingFact ?? null,
  bound: boundSummaryOf(row.snapshot),
})

/**
 * The refutation scope of a row: its operation, probing persona, and concrete probed path. A refutation (e.g. an
 * entitled admin, or a canary absent from one object) speaks only for that persona on that object, never for every
 * other persona / object of the same route template.
 */
const refutationKey = (b: BoundRowSummary): string =>
  JSON.stringify([b.op, b.probeActorPersona, b.probePath])

const coveredBy = (c: ConfirmedLeadOperation, b: BoundRowSummary): boolean =>
  c.origin === b.origin &&
  (leadOperationKeyCovers(c.operationKey, b.operationKey) ||
    leadOperationKeyCovers(b.operationKey, c.operationKey))

/**
 * The streaming form of the selector: `add` each decoded row in attempt order (the caller may release the hydrated
 * capsule right after), then `select` once. Retains only each row's scalar projection, never its `facts`.
 */
export interface WireLeadAccumulator {
  add(row: SealedKisRow): void
  select(confirmed: readonly ConfirmedLeadOperation[], maxLeads: number): WireLeadSelection
}

export function createWireLeadAccumulator(): WireLeadAccumulator {
  const rows: WireLeadRowSummary[] = []
  return {
    add: row => void rows.push(summaryOf(row)),
    select: (confirmed, maxLeads) => selectFromSummaries(rows, confirmed, maxLeads),
  }
}

function selectFromSummaries(
  rows: readonly WireLeadRowSummary[],
  confirmed: readonly ConfirmedLeadOperation[],
  maxLeads: number,
): WireLeadSelection {
  const drops = new Map<WireLeadDrop, number>()
  const count = (reason: WireLeadDrop): void => void drops.set(reason, (drops.get(reason) ?? 0) + 1)
  const live = rows.flatMap(r => (r.bound ? [{ outcome: r.outcome, b: r.bound }] : []))
  const refuting = live.filter(r => r.b.suppresses)
  const refuted = new Set(refuting.map(r => refutationKey(r.b)))
  const anonPublic = new Set(live.filter(r => r.b.anonServed).map(r => r.b.op))
  const kernelConfirmed = new Set(live.filter(r => r.outcome === 'confirmed').map(r => r.b.op))
  const leads: VerificationLead[] = []
  const selected = new Set<string>()
  for (const r of rows) {
    if (r.outcome !== 'rejected') continue
    const b = r.bound
    if (!b) {
      count('probe_operation_unbound')
      continue
    }
    const cls = classifyKernelRejectCode(r.reasonCode)
    if (!is2xx(b.probeStatus) || b.probeIsAnon) count('probe_not_live_authenticated_2xx')
    else if (isHardDropRejectClass(cls)) count('reject_class_not_admissible')
    else if (kernelConfirmed.has(b.op) || confirmed.some(c => coveredBy(c, b)))
      count('operation_already_confirmed')
    else if (refuted.has(refutationKey(b))) count('operation_kernel_refuted')
    else if (anonPublic.has(b.op)) count('operation_anon_2xx')
    else if (selected.has(b.op)) count('duplicate_operation')
    else if (leads.length >= maxLeads) count('tier2_budget_exhausted')
    else {
      selected.add(b.op)
      leads.push(
        mintVerificationLead({
          admitClass: cls as LeadAdmitClass,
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
          missingFact: r.missingFact,
        }),
      )
    }
  }
  return { leads, drops, refutingCapsules: refuting.length }
}

/** The pure pre-close selector: one open lead per operation, bounded by the registered Tier 2 budget. */
export function selectWireLeads(input: WireLeadSelectionInput): WireLeadSelection {
  const acc = createWireLeadAccumulator()
  for (const row of input.rows) acc.add(row)
  return acc.select(input.confirmed, input.maxLeads)
}
