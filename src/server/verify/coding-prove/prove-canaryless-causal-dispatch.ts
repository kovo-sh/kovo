/**
 * Canary-less custody W0b / R2: host dispatch of the tenancy custody paths that hang on no bound host owner mint
 * (`layer: verify`, a `prove-host-settlement.ts` sibling). The host only routes recorded exchanges; the kernel judges.
 *  - `dispatchCanarylessRound`: a round that bound no owner canary (no seed mint, no adopted baseline) and tags ONE
 *    probe settles its causal claim on the pure causal kernel before the settlement's missing-canary exit: a WRITE or
 *    (CC-R4) a DELETE on `settleCanarylessCausalWrite`, a READ on `settleCanarylessCausalRead`; every other mode keeps
 *    the legacy diagnostic (`not_applicable`).
 *  - `vetoConfirmedTenancy`: a kernel-confirmed tenancy verdict is re-judged, veto-only (it never confirms), by CT-A
 *    baseline custody of a no-mint read baseline (an `adoptRecordedValue` value or the host's firstSight inference).
 *    Seeing an id in a response does not prove the owner tenant's exclusive custody: an id that first appears in a
 *    plain owner `GET` of a shared authenticated catalog is served to every tenant. The round's earliest pre-probe
 *    response showing the id classifies its custody (attested host values only, never vocabulary): `write_minted` (a
 *    2xx non-read of an authenticated owner-tenant persona returned the id its request never carried, or its PRG
 *    answer's custodied `Location` minted that id as a path segment; a
 *    `202 Accepted` source counts only once a later pre-probe same-persona 2xx read serves it, RFC 9110 §15.3.3, until
 *    then `deferred_unmaterialized`, a veto), else `read_sighted`, which confirms only beside a same-operation
 *    third-tenant denial (`sameOperationOutsiderDenied`). A host mint plaintext is never vetoed here.
 */
import type { TenancyCanaryInput } from '../../kernel/index.ts'
import { exchangeIsPostRedirectGet } from '../../kernel/support/typed-outcome.ts'
import type { AnonControlCall } from './auto-armer/plan.ts'
import { settleCanarylessCausalRead } from './prove-canaryless-read-settlement.ts'
import {
  settleCanarylessCausalWrite,
  type CanarylessWriteSettlement,
} from './prove-canaryless-write-settlement.ts'
import { sameOperationOutsiderDenied } from './support/cross-tenant-controls.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { mintedLocationSegmentsOf } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  isHttp2xx,
  isTenantAttributedActor,
  stepOf,
} from './prove-request-targets.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import type { SettlementPlan } from './projector/sealed-settlement.ts'
import type { SettlementProbeSelection } from './support/settlement-probe.ts'
import type { OwnerBaselineBinding } from './support/prove-exchange-custody-leaves.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'

/** Settlement counter: a kernel confirmation on a no-mint read baseline the custody veto refused. */
export const BASELINE_CUSTODY_VETO_COUNTER = 'coding_prove.tenancy.baseline_custody_veto'

type TenancyMode = TenancyCanaryInput['mode']

/** PGT5-K6 / R2: routes an unbound tenancy round (no owner mint, no baseline) by mode (module doc). */
export async function dispatchCanarylessRound(
  plan: SettlementPlan,
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  mode: TenancyMode,
  selected: SettlementProbeSelection<RecordedProveExchange>,
  pathTemplate: string | undefined,
): Promise<CanarylessWriteSettlement> {
  if (selected.kind !== 'probe') return { kind: 'not_applicable' }
  switch (mode) {
    case 'write':
    case 'delete':
      return settleCanarylessCausalWrite(
        plan,
        core,
        state,
        call,
        selected.probe,
        pathTemplate,
        mode,
      )
    case 'read':
      return settleCanarylessCausalRead(plan, core, state, call, selected.probe, pathTemplate)
    case 'secondary_fk_write':
    case 'derived_copy':
      return { kind: 'not_applicable' }
    default: {
      const unreachable: never = mode
      throw new TypeError(`unknown tenancy mode ${JSON.stringify(unreachable)}`)
    }
  }
}

/** A kernel-confirmable tenancy verdict and the recorded picks it rests on. */
export interface ConfirmedTenancyClaim {
  readonly result: RoundExecutionResult
  readonly probe: RecordedProveExchange
  /** The read baseline the verdict bound when NO seed / grant mint bound the owner (`null`: host mint custody). */
  readonly noMintBaseline: OwnerBaselineBinding<RecordedProveExchange> | null
}

/**
 * The ONE custody veto of a kernel-confirmed tenancy verdict (module doc), else `null` (an unconfirmed result, a
 * mint-bound owner, a host mint plaintext and a write-minted or outsider-denied baseline are never touched). Facts
 * only: the custody class, the source step, the missing leg and the host remedy, never the id itself.
 *
 * Invariant (veto-only, pinned in `tests/prove-canaryless-host-dispatch.test.ts`): a confirmed verdict whose owner no
 * host / seed / grant mint bound survives only when the round's EARLIEST pre-probe response carrying the baseline id
 * is (a) an owner-tenant 2xx (or PRG `Location`-minting) non-read whose request never carried the id (a `202` only once
 * a later pre-probe same-persona 2xx read serves it), or (b) any other sighting beside a never-served same-operation third-tenant denial;
 * otherwise it becomes `missing_same_operation_denied_control` (`missing_before_readback` for an unmaterialized `202`).
 * Post-probe exchanges never rescue custody, and the veto never returns a confirmed result.
 * Not a duplicate: the kernel judges the adopted id as the owner anchor and confirms a shared-catalog id every tenant
 * is served (`tests/dbadopt-option-a-async202-and-cta.test.ts`, gallery clean twin); the former exported
 * `baselineCustodyVeto` was folded into this function, the sole host custody veto of a no-mint baseline.
 */
export async function vetoConfirmedTenancy(
  core: ProveHostCore,
  state: RoundState,
  claim: ConfirmedTenancyClaim,
  pathTemplate: string | undefined,
): Promise<RoundExecutionResult | null> {
  if (!claim.result.confirmed) return null
  const { probe, noMintBaseline: baseline } = claim
  if (baseline === null) return null
  if (state.canaries.some(c => c.plaintext === baseline.canary)) return null
  const { exchanges } = state
  const custody = custodyOf(exchanges, baseline.canary, baseline.ownerTenant, probe)
  if (custody.kind === 'write_minted') return null
  if (
    custody.kind === 'read_sighted' &&
    sameOperationOutsiderDenied(exchanges, baseline.canary, baseline.ownerTenant, probe)
  )
    return null
  core.onCounter?.(BASELINE_CUSTODY_VETO_COUNTER)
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

/** The write answered the id: a 2xx, or a PRG whose custodied `Location` minted `value` as a whole path segment. */
const answersMint = (ex: RecordedProveExchange, value: string): boolean =>
  isHttp2xx(ex.status) ||
  (exchangeIsPostRedirectGet(ex) && mintedLocationSegmentsOf(ex).some(s => s.value === value))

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
    answersMint(source, value) &&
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
