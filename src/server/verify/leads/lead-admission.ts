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

interface RowView {
  readonly row: SealedKisRow
  readonly probe: KisFact
  readonly origin: string
  readonly operationKey: string
  readonly op: string
  /** Every other sealed fact of the capsule on the probe's operation (the Judged pass truth table). */
  readonly sameOp: readonly KisFact[]
}

function viewOf(row: SealedKisRow): RowView | null {
  const s = row.snapshot
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  const op = probe ? operationOf(probe, s) : null
  if (!probe || !op) return null
  const sameOp = s.facts.filter(f => f !== probe && operationOf(f, s) === op)
  const space = op.indexOf(' ')
  return { row, probe, origin: op.slice(0, space), operationKey: op.slice(space + 1), op, sameOp }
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
const suppresses = (v: RowView): boolean => {
  if (v.row.snapshot.outcome !== 'rejected') return false
  const cls = classifyKernelRejectCode(rowCode(v.row.snapshot))
  return cls === 'refuted' || cls === 'integrity' || wireEffectRefutes(v.row.snapshot)
}
/**
 * The refutation scope of a row: its operation, probing persona, and concrete probed path. A refutation (e.g. an
 * entitled admin, or a canary absent from one object) speaks only for that persona on that object, never for every
 * other persona / object of the same route template.
 */
const refutationKey = (v: RowView): string =>
  JSON.stringify([v.op, v.probe.actorPersona ?? null, v.probe.path])
/** A sealed anonymous 2xx on the row's operation: its own same-operation facts, or the capsule's anon arm. */
const anonServed = (v: RowView): boolean => {
  const s = v.row.snapshot
  const anonArm = s.facts.filter(f => s.claims.anonControls.includes(f.exchangeId))
  return [v.probe, ...v.sameOp, ...anonArm].some(f => isAnon(f) && is2xx(f.status))
}

const coveredBy = (c: ConfirmedLeadOperation, v: RowView): boolean =>
  c.origin === v.origin &&
  (leadOperationKeyCovers(c.operationKey, v.operationKey) ||
    leadOperationKeyCovers(v.operationKey, c.operationKey))

/** The pure pre-close selector: one open lead per operation, bounded by the registered Tier 2 budget. */
export function selectWireLeads(input: WireLeadSelectionInput): WireLeadSelection {
  const drops = new Map<WireLeadDrop, number>()
  const count = (reason: WireLeadDrop): void => void drops.set(reason, (drops.get(reason) ?? 0) + 1)
  const views = input.rows.map(viewOf)
  const live = views.filter((v): v is RowView => v !== null)
  const refuting = live.filter(suppresses)
  const refuted = new Set(refuting.map(refutationKey))
  const anonPublic = new Set(live.filter(anonServed).map(v => v.op))
  const kernelConfirmed = new Set(
    live.filter(v => v.row.snapshot.outcome === 'confirmed').map(v => v.op),
  )
  const leads: VerificationLead[] = []
  const selected = new Set<string>()
  input.rows.forEach((row, i) => {
    const s = row.snapshot
    const v = views[i]
    if (s.outcome !== 'rejected') return
    if (!v) return count('probe_operation_unbound')
    const cls = classifyKernelRejectCode(rowCode(s))
    if (!is2xx(v.probe.status) || isAnon(v.probe)) return count('probe_not_live_authenticated_2xx')
    if (isHardDropRejectClass(cls)) return count('reject_class_not_admissible')
    if (kernelConfirmed.has(v.op) || input.confirmed.some(c => coveredBy(c, v)))
      return count('operation_already_confirmed')
    if (refuted.has(refutationKey(v))) return count('operation_kernel_refuted')
    if (anonPublic.has(v.op)) return count('operation_anon_2xx')
    if (selected.has(v.op)) return count('duplicate_operation')
    if (leads.length >= input.maxLeads) return count('tier2_budget_exhausted')
    selected.add(v.op)
    leads.push(
      mintVerificationLead({
        admitClass: cls as LeadAdmitClass,
        origin: v.origin,
        operationKey: v.operationKey,
        family: s.oracle,
        oracle: s.oracle,
        reasonCode: rowCode(s),
        probeExchangeId: v.probe.exchangeId,
        witnesses: [
          {
            kind: 'wire_probe_2xx',
            exchangeIds: [v.probe.exchangeId, ...v.sameOp.map(f => f.exchangeId)],
          },
        ],
        kisSnapshotId: row.id,
        missingFact: s.verdict.missingFact ?? null,
      }),
    )
  })
  return { leads, drops, refutingCapsules: refuting.length }
}
