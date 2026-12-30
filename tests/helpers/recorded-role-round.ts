/**
 * A recorded same-tenant role round as Tier 1 judges it today: the production projector (`buildWireRbacInput`) picks the
 * wire RBAC core's arms off one sealed round, and the unchanged core settles them. The corpus rounds the retired
 * `intra_tenant_rbac` lattice confirmed or rejected replay through here, so every recorded clean twin still guards the core
 * that replaced it (`AKS-M5-PLAIN-RBAC: a`: a served probe nobody was refused is an open policy, argued by Tier 2).
 */
import type { StateUniverse } from '../../src/server/kernel/authz/types.ts'
import type { WireRbacInput } from '../../src/server/kernel/authz/wire-rbac-core.ts'
import type { IntraTenantRbacExchange } from '../../src/server/kernel/index.ts'
import { settleWireRbac } from '../../src/server/kernel/index.ts'
import type { HostCanary } from '../../src/server/kernel/causal/db-row-diff-types.ts'
import { sealLiveEvidenceView } from '../../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import { foldRequestHeaders } from '../../src/server/kernel/support/object-address-planes.ts'
import { projectFactEvidence } from '../../src/server/kernel/support/typed-outcome.ts'
import type { SealedSighting } from '../../src/server/verify/coding-prove/prove-auto-infer.ts'
import type { AttestedRound } from '../../src/server/verify/coding-prove/projector/attested-round.ts'
import { EFFECT_POLICY_OPEN } from '../../src/server/core/ports/reject-reason-codes.ts'
import { buildWireRbacInput } from '../../src/server/verify/coding-prove/projector/wire-rbac-input.ts'
import { isHttp2xx } from '../../src/server/verify/coding-prove/prove-request-targets.ts'
import {
  captureWireRbacSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import type { ForkId, S0EpochId } from '../../src/shared/brands.ts'

/** One recorded role round: every hop the case recorded, the probe among them. */
export interface RecordedRoleRound {
  readonly exchanges: readonly IntraTenantRbacExchange[]
  readonly probeId: string
  /** Values the host attests for the prober alone (empty: none, so no role write names it). */
  readonly proberIds: readonly string[]
  /** The host canary the round planted or sent, when it recorded one. */
  readonly marker: string | null
}

/**
 * The parity pins' frozen name for a recorded round whose probe the target never served. The live settlement words the
 * same round `rbac_probe_not_served` (`rbac.choreography.ts`).
 */
const RECORDED_PROBE_NOT_SERVED = 'missing_role_restriction_premise'

export interface RoleRoundVerdict {
  readonly confirmed: boolean
  /** `confirmed`, `effect_policy_open`, `missing_role_restriction_premise`, the core's reject code, or `unsealed_round`. */
  readonly outcome: string
  readonly reason: string
}

const textOf = (body: unknown): string | null =>
  body === undefined || body === null
    ? null
    : typeof body === 'string'
      ? body
      : JSON.stringify(body)

const targetOf = (e: IntraTenantRbacExchange): string => {
  if (e.path.includes('?') || !e.query || Object.keys(e.query).length === 0) return e.path
  return `${e.path}?${new URLSearchParams(e.query)}`
}

const rawOf = (e: IntraTenantRbacExchange, i: number): RawFactExchangeInput => ({
  exchangeId: e.exchangeId,
  seq: e.seq ?? i + 1,
  sentOrder: e.sentOrder ?? null,
  doneOrder: e.doneOrder ?? null,
  origin: e.origin,
  method: e.method,
  pathAndQuery: targetOf(e),
  actorPersona: e.actorPersona,
  tenant: e.actorTenant,
  role: e.actorRole,
  status: e.status,
  requestHeaders: e.requestHeaders ?? {},
  requestBody: textOf(e.requestBody),
  responseHeaders: e.responseHeaders ?? {},
  responseBody: e.responseBody ?? textOf(e.responseJson),
  ...(e.wireAuthCustody ? { wireAuthCustody: e.wireAuthCustody } : {}),
})

const unsealed = (reason: string): RoleRoundVerdict => ({
  confirmed: false,
  outcome: 'unsealed_round',
  reason,
})

const sealRecordedRoleRound = ({ exchanges, probeId, marker }: RecordedRoleRound) =>
  sealRecordedRound({ exchanges, probeId, canaries: marker === null ? [] : [marker] })

/** The round sealed as an AuthZ projector reads it, or why the seal refused it. */
export function sealRecordedRound(round: {
  readonly exchanges: readonly IntraTenantRbacExchange[]
  readonly probeId: string
  /** The host canaries the round planted or sent, oldest first. */
  readonly canaries: readonly string[]
}): AttestedRound | string {
  const inOrder = [...round.exchanges].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
  const rawExchanges = inOrder.map(rawOf)
  const graph = buildEvidenceFactGraph({ exchanges: rawExchanges, mintedCanaries: [] })
  const p = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  if (p === null) return 'the recorded round has no sealed view'
  const { view } = p
  const hops = inOrder.flatMap((e, i): SealedSighting[] => {
    const ref = view.ref(e.exchangeId)
    if ('kind' in ref) return []
    const raw = rawExchanges[i]!
    const request = {
      method: e.method,
      target: raw.pathAndQuery!,
      headers: foldRequestHeaders(e.requestHeaders ?? {}),
      attestedAuthHeaders: [],
      body: raw.requestBody ?? null,
    }
    // The projector reads only these fields of the recorded hop; a corpus case holds no other host plane.
    const ex = {
      exchangeId: e.exchangeId,
      method: e.method,
      pathAndQuery: raw.pathAndQuery!,
      requestBody: raw.requestBody ?? undefined,
      status: e.status,
      responseHeaders: e.responseHeaders ?? {},
      responseBody: raw.responseBody ?? '',
      rawRequestHeaders: e.requestHeaders ?? {},
      requestHeaders: e.requestHeaders ?? {},
      actorPersona: e.actorPersona ?? 'anonymous',
      actorTenant: e.actorTenant,
      actorRole: e.actorRole,
    } as unknown as SealedSighting['ex']
    return [{ ex, at: { ref, principal: e.actorPersona, request } }]
  })
  const probe = hops.find(h => h.ex.exchangeId === round.probeId)
  if (hops.length !== inOrder.length || probe === undefined)
    return 'the seal refused a recorded hop'
  const ledger = hops.map(h => h.at)
  const universe: StateUniverse = {
    kind: 'hermetic_s0_fork',
    forkId: 'fk_recorded' as ForkId,
    s0Epoch: 'ep_recorded' as S0EpochId,
    heapEpoch: 0,
    sessionCustody: 's0_immutable_vault',
    ledgerDispatches: ledger.map(x => x.ref),
  }
  const canaries = round.canaries as readonly HostCanary[]
  return {
    ...{ view, rawExchanges, universe, hops, ledger, probe, canaries, canaryLeaves: canaries },
    isRead: h => {
      const operation = view.decodedOperation(h.at.ref)
      return operation.ok && operation.value.isReadOperation
    },
    dbWrite: null,
  }
}

/** The wire core input the projector builds from a recorded round (`null`: it built none, so no claim was put). */
export function recordedRoleRoundInput(round: RecordedRoleRound): WireRbacInput | null {
  const attested = sealRecordedRoleRound(round)
  if (typeof attested === 'string') return null
  const build = buildWireRbacInput(attested, round.proberIds)
  return build.kind === 'input' ? build.input : null
}

/** The capsule the live lane seals for a round the core judged (throws when the projector built no input). */
export function captureRecordedRoleRound(
  round: RecordedRoleRound,
  opId: string,
  priorRunGrants: readonly KisFact[] = [],
): KernelInputSnapshotV1 {
  const attested = sealRecordedRoleRound(round)
  if (typeof attested === 'string') throw new Error(attested)
  const build = buildWireRbacInput(attested, round.proberIds)
  if (build.kind !== 'input') throw new Error(`no core input: ${build.reason}`)
  const meta = { exchanges: attested.rawExchanges, priorRunGrants, opId }
  return captureWireRbacSnapshot(build.input, settleWireRbac(build.input), meta)
}

export function judgeRecordedRoleRound(round: RecordedRoleRound): RoleRoundVerdict {
  const attested = sealRecordedRoleRound(round)
  if (typeof attested === 'string') return unsealed(attested)
  const build = buildWireRbacInput(attested, round.proberIds)
  if (build.kind !== 'input') {
    // The settlement's own reading (`rbac.choreography.ts`): a probe the target never served leaves no policy open.
    const outcome = isHttp2xx(attested.probe.ex.status)
      ? EFFECT_POLICY_OPEN
      : RECORDED_PROBE_NOT_SERVED
    return { confirmed: false, outcome, reason: build.reason }
  }
  const settled = settleWireRbac(build.input)
  if (settled.kind === 'effect_policy_open')
    return { confirmed: false, outcome: EFFECT_POLICY_OPEN, reason: settled.reason }
  const { verdict } = settled
  return verdict.confirmed
    ? { confirmed: true, outcome: 'confirmed', reason: verdict.reason }
    : { confirmed: false, outcome: verdict.rejectedBy ?? 'unnamed_refusal', reason: verdict.reason }
}
