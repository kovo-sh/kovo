/**
 * Canary-less custody W0b: host dispatch of the tenancy custody paths that hang on no bound host victim mint
 * (`layer: verify`, a `prove-host-settlement.ts` sibling). The host only routes recorded exchanges; the kernel judges.
 *  - `dispatchCanarylessRound`: a WRITE round that bound no victim canary (no seed mint, no adopted baseline) and tags
 *    ONE probe settles its causal claim on the pure causal kernel (`settleCanarylessCausalWrite`) before the
 *    settlement's missing-canary exit; every other round keeps the legacy diagnostic (`not_applicable`).
 *  - `vetoConfirmedTenancy`: a kernel-confirmed tenancy verdict is re-judged, veto-only (it never confirms):
 *    1. CT-A baseline custody of a no-mint read baseline (an `adoptRecordedValue` value or the host's firstSight
 *       inference). Seeing an id in a response does not prove the owner tenant's exclusive custody: an id that first
 *       appears in a plain owner `GET` of a shared authenticated catalog is served to every tenant. The round's earliest
 *       pre-probe response showing the id classifies its custody (attested host values only, never vocabulary):
 *       `write_minted` (a 2xx non-read of an authenticated owner-tenant persona returned the id its request never
 *       carried; a `202 Accepted` source counts only once a later pre-probe same-persona 2xx read serves it, RFC 9110
 *       §15.3.3, until then `deferred_unmaterialized`, a veto), else `read_sighted`, which confirms only beside a
 *       same-operation third-tenant denial (`sameOperationOutsiderDenied`). A host mint plaintext is never vetoed here.
 *    2. C95-S1D: a confirmed write with a create, baseline and readback also settles through the causal kernel
 *       (`armCausalTenancyDelta`); a causal miss vetoes, a confirmation or an unarmed claim keeps the legacy verdict.
 */
import type { TenancyCanaryInput } from '../../kernel/index.ts'
import {
  settleCanarylessCausalWrite,
  type CanarylessWriteSettlement,
} from './prove-canaryless-write-settlement.ts'
import {
  armCausalTenancyDelta,
  evaluateCausalProofWithKis,
  type CausalDeltaClaim,
} from './prove-causal-authz-settlement.ts'
import { sameOperationOutsiderDenied } from './prove-cross-tenant-control-planner.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  isHttp2xx,
  isTenantAttributedActor,
  stepOf,
} from './prove-request-targets.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import type {
  SettlementProbeSelection,
  VictimBaselineBinding,
} from './prove-tenant-choreography.ts'
import { rejectedSettlement, withObligationUnsat } from './prove-terminal-evidence.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'

/** Settlement counter: a kernel confirmation on a no-mint read baseline the custody veto refused. */
export const BASELINE_CUSTODY_VETO_COUNTER = 'coding_prove.tenancy.baseline_custody_veto'

type TenancyMode = TenancyCanaryInput['mode']

/**
 * PGT5-K6: routes an unbound tenancy round (no victim mint, no baseline) to the canary-less causal write settlement
 * (module doc). `legacyHint` is the missing-canary guidance an unarmed causal claim keeps.
 */
export async function dispatchCanarylessRound(
  core: ProveHostCore,
  state: RoundState,
  mode: TenancyMode,
  selected: SettlementProbeSelection<RecordedProveExchange>,
  pathTemplate: string | undefined,
  legacyHint: string,
): Promise<CanarylessWriteSettlement> {
  if (mode !== 'write' || selected.kind !== 'probe') return { kind: 'not_applicable' }
  return settleCanarylessCausalWrite(core, state, selected.probe, pathTemplate, legacyHint)
}

/** A kernel-confirmable tenancy verdict and the recorded picks it rests on. */
export interface ConfirmedTenancyClaim {
  readonly mode: TenancyMode
  readonly result: RoundExecutionResult
  readonly probe: RecordedProveExchange
  /** The read baseline the verdict bound when NO seed / grant mint bound the victim (`null`: host mint custody). */
  readonly noMintBaseline: VictimBaselineBinding<RecordedProveExchange> | null
  readonly victimSetup: RecordedProveExchange | undefined
  readonly beforeRead: RecordedProveExchange | undefined
  readonly afterRead: RecordedProveExchange | undefined
}

/** The veto of a kernel-confirmed tenancy verdict (module doc), else `null` (an unconfirmed result is never touched). */
export async function vetoConfirmedTenancy(
  core: ProveHostCore,
  state: RoundState,
  claim: ConfirmedTenancyClaim,
  pathTemplate: string | undefined,
): Promise<RoundExecutionResult | null> {
  if (!claim.result.confirmed) return null
  const { mode, probe, noMintBaseline, victimSetup, beforeRead, afterRead } = claim
  if (noMintBaseline !== null) {
    const plaintexts = state.canaries.map(c => c.plaintext)
    const veto = baselineCustodyVeto(
      state.exchanges,
      noMintBaseline,
      probe,
      plaintexts,
      pathTemplate,
    )
    if (veto !== null) {
      core.onCounter?.(BASELINE_CUSTODY_VETO_COUNTER)
      return veto
    }
  }
  if (mode !== 'write' || !victimSetup || !beforeRead || !afterRead) return null
  const causal = { probe, create: victimSetup, baseline: beforeRead, readback: afterRead }
  return causalDeltaVeto(core, state, causal, pathTemplate)
}

/** How the round's earliest pre-probe response showing the baseline id attests the owner tenant's custody of it. */
type BaselineCustody =
  | { readonly kind: 'write_minted' }
  | { readonly kind: 'deferred_unmaterialized'; readonly source: RecordedProveExchange }
  | { readonly kind: 'read_sighted'; readonly source: RecordedProveExchange | null }

/** `value` appears verbatim in the request line, body, or any request header value. */
const requestCarries = (ex: RecordedProveExchange, value: string): boolean =>
  [ex.pathAndQuery, ex.requestBody ?? '', ...Object.values(ex.requestHeaders)].some(w =>
    w.includes(value),
  )

/** `value` appears verbatim in the response body or any response header value (a `Location` included). */
const responseCarries = (ex: RecordedProveExchange, value: string): boolean =>
  [ex.responseBody, ...Object.values(ex.responseHeaders)].some(w => w.includes(value))

function custodyOf(
  exchanges: readonly RecordedProveExchange[],
  value: string,
  ownerTenant: string,
  probe: RecordedProveExchange,
): BaselineCustody {
  const prior = exchanges.filter(e => e.seq < probe.seq).sort((a, b) => a.seq - b.seq)
  const source = prior.find(e => responseCarries(e, value)) ?? null
  const ownerWrite =
    source !== null &&
    isTenantAttributedActor(source) &&
    norm(source.actorTenant) === norm(ownerTenant) &&
    isHttp2xx(source.status) &&
    !decodedRequestOf(source).isReadOperation &&
    !requestCarries(source, value)
  if (!ownerWrite) return { kind: 'read_sighted', source }
  if (source.status !== 202) return { kind: 'write_minted' }
  const materialized = prior.some(
    e =>
      e.seq > source.seq &&
      e.actorPersona === source.actorPersona &&
      e.actorTenant === source.actorTenant &&
      isHttp2xx(e.status) &&
      decodedRequestOf(e).isReadOperation &&
      !requestCarries(e, value) &&
      responseCarries(e, value),
  )
  return materialized ? { kind: 'write_minted' } : { kind: 'deferred_unmaterialized', source }
}

/**
 * The custody veto of a kernel-confirmed no-mint read baseline (module doc), else `null`. Facts only: the custody
 * class, the source step, the missing leg and the host remedy, never the id itself.
 */
export function baselineCustodyVeto(
  exchanges: readonly RecordedProveExchange[],
  baseline: VictimBaselineBinding<RecordedProveExchange>,
  probe: RecordedProveExchange,
  hostMintPlaintexts: readonly string[],
  pathTemplate: string | undefined,
): RoundExecutionResult | null {
  if (hostMintPlaintexts.includes(baseline.canary)) return null
  const custody = custodyOf(exchanges, baseline.canary, baseline.ownerTenant, probe)
  if (custody.kind === 'write_minted') return null
  if (
    custody.kind === 'read_sighted' &&
    sameOperationOutsiderDenied(exchanges, baseline.canary, baseline.ownerTenant, probe)
  )
    return null
  const deferred = custody.kind === 'deferred_unmaterialized'
  const fact = {
    baseline_custody: custody.kind,
    source_step: custody.source === null ? null : stepOf(exchanges, custody.source),
    missing_leg: deferred ? 'owner_readback_of_deferred_create' : 'same_operation_outsider_denial',
    remedy: 'create_fresh_object_in_round',
  }
  return rejectedSettlement(
    pathTemplate,
    deferred ? 'missing_before_readback' : 'missing_same_operation_denied_control',
    `baseline_custody_fact: ${JSON.stringify(fact)}`,
  )
}

/**
 * C95-S1D: settles an armed cross-tenant typed-state delta (or K6's same-tenant small-domain transition) through
 * `kernel.evaluateCausalProof`. A kernel miss is the veto (its typed UNSAT relayed); a confirmation or an unarmed claim keeps the legacy verdict.
 */
async function causalDeltaVeto(
  core: ProveHostCore,
  state: RoundState,
  claim: CausalDeltaClaim,
  pathTemplate: string | undefined,
): Promise<RoundExecutionResult | null> {
  // A legacy canary kernel already confirmed this round: the causal request only vetoes it.
  const arming = await armCausalTenancyDelta(core, state, claim, { kind: 'owner_canary_veto' })
  if (arming.kind === 'not_applicable') return null
  if (arming.kind === 'unarmed') {
    core.onCounter?.(`coding_prove.causal_authz.unarmed.${arming.reason}`)
    return null
  }
  const verdict = evaluateCausalProofWithKis(core, arming.request)
  if (verdict.ok) {
    core.onCounter?.('coding_prove.causal_authz.confirmed')
    return null
  }
  core.onCounter?.(`coding_prove.causal_authz.vetoed.${verdict.rejectCode}`)
  const u = verdict.unsat
  const miss =
    'cause' in u
      ? `obligation:${u.cause.kind}`
      : `${'primitive' in u ? u.primitive : u.family}:${u.reason}`
  const hint = `causal ${verdict.rejectCode} (${miss}); next move: ${u.nextMove}`
  const rejection = rejectedSettlement(pathTemplate, verdict.rejectCode, hint)
  return 'cause' in u ? withObligationUnsat(rejection, u) : rejection
}
