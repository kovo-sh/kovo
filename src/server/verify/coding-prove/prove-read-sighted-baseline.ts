/**
 * Baseline custody veto for a no-mint tenancy read (`layer: verify`, `prove-host-settlement.ts` sibling). It can only
 * refute a kernel confirmation, never confirm one.
 *
 * A read baseline with no seed mint (an `adoptRecordedValue` value or the host's firstSight inference) is an id the
 * owner tenant was shown. Seeing an id in a response does not prove the owner tenant has exclusive custody of it. An id
 * that first appears in a plain owner `GET` of a shared authenticated catalog is served to every tenant, and a
 * cross-tenant read of it is no isolation breach. The round's earliest pre-probe response showing the id therefore
 * classifies its custody (attested host values only, never vocabulary):
 *   - `write_minted`: a 2xx non-read operation of an authenticated owner-tenant persona returned the id, and that
 *     request never carried it (the owner's own create). A `202 Accepted` source counts only once a later pre-probe
 *     same-persona 2xx read serves the id it never sent (RFC 9110 §15.3.3: the commit is deferred). Until then it is
 *     `deferred_unmaterialized` (veto);
 *   - `read_sighted`: anything else (a read, a write that echoed a value it was sent, another persona's response, or
 *     no pre-probe sighting at all). It confirms only beside a same-operation outsider denial: before the probe, an
 *     authenticated persona of a named third tenant (neither the owner's nor the prober's) at the prober's role got
 *     403 / 404 on the probe's operation for that exact id, and that persona was never served it before the probe.
 * A host mint plaintext (a formatted `victimCanary`) is host custody, never an observed id: it is never vetoed here.
 */
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  isHttp2xx,
  isTenantAttributedActor,
  requestTargetsOf,
  stepOf,
} from './prove-request-targets.ts'
import { proveOperationKeyOf, type VictimBaselineBinding } from './prove-tenant-choreography.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'

/** Settlement counter: a kernel confirmation on a no-mint read baseline the custody veto refused. */
export const BASELINE_CUSTODY_VETO_COUNTER = 'coding_prove.tenancy.baseline_custody_veto'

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

/** A pre-probe same-operation 403 / 404 on `value` for a third-tenant persona at the prober's role, never later served. */
function outsiderDenied(
  exchanges: readonly RecordedProveExchange[],
  value: string,
  ownerTenant: string,
  probe: RecordedProveExchange,
): boolean {
  const op = proveOperationKeyOf(probe)
  const sameOp = (e: RecordedProveExchange): boolean =>
    e.seq < probe.seq && proveOperationKeyOf(e) === op && requestTargetsOf(e).includes(value)
  return exchanges.some(
    e =>
      sameOp(e) &&
      (e.status === 403 || e.status === 404) &&
      isTenantAttributedActor(e) &&
      isNamedTenant(e.actorTenant) &&
      norm(e.actorTenant) !== norm(ownerTenant) &&
      norm(e.actorTenant) !== norm(probe.actorTenant) &&
      norm(e.actorRole) === norm(probe.actorRole) &&
      !exchanges.some(f => sameOp(f) && f.actorPersona === e.actorPersona && isHttp2xx(f.status)),
  )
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
    outsiderDenied(exchanges, baseline.canary, baseline.ownerTenant, probe)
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
