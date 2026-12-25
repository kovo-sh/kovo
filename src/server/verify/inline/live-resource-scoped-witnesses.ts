/**
 * Live resource-scoped access witnesses (`layer: verify`): projects the run's `HostFactLog` exchanges into per-resource
 * `(tenant, scopeId, opKey, persona)` allow / deny witnesses for the scoped persona order
 * (`core/auth/scoped-persona-rank.ts`). Everything is read off the recorded wire, nothing script-declared:
 *   - custody-bound: the exchange carries a host-stamped persona + tenant and >= 1 non-empty principal credential;
 *   - scope: the concrete id segments the canonical route template collapses (`/x/<id>/y` -> `[origin, <id>]`); an
 *     exchange with no concrete id segment names no resource and yields no witness;
 *   - op: the host-stamped canonical operation key (never contains concrete ids);
 *   - outcome: the protocol-aware semantic outcome (`ok` = allow, `denied` = deny; anything else is no witness).
 * A denial is a witness only when (a) another persona was allowed on the same cell with a request plane matching the
 * denial modulo credentials (`nonCredHeadersMatch`), so a one-sided shaping header never explains it, and (b) the
 * denied credential is shown live AFTER the denial (a later allow by the same persona + tenant + credential), so an
 * expired or revoked session is never attributed as a lack of access.
 */
import {
  createScopedPersonaRankPort,
  type ScopedAccessWitness,
  type ScopedPersonaRankPort,
} from '../../core/auth/scoped-persona-rank.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import {
  canonicalAttestedAuthHeaders,
  credentialHeaderEntries,
  nonCredHeadersMatch,
  type HeaderPlane,
} from '../../kernel/support/request-credentials.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'

type Fact = Readonly<HostExchangeFact>

/** One custody-bound, resource-scoped observation before denial attribution. */
interface ScopedObservation {
  readonly seq: number
  readonly tenant: string
  readonly scopeId: string
  readonly opKey: string
  readonly persona: string
  readonly allow: boolean
  readonly plane: HeaderPlane
  /** Canonical principal-credential fingerprint (header names + values; never leaves this module). */
  readonly credential: string
}

const pathSegments = (pathAndQuery: string): readonly string[] =>
  pathAndQuery
    .split('#', 1)[0]!
    .split('?', 1)[0]!
    .split('/')
    .filter(s => s !== '')

/** Concrete id segments of the path (positions the canonical template collapses to `:id`), else `null`. */
function scopeOf(f: Fact): string | null {
  const concrete = pathSegments(f.pathAndQuery),
    template = pathSegments(normalizeRouteTemplate(f.pathAndQuery))
  if (concrete.length !== template.length) return null
  const ids = concrete.filter((seg, i) => template[i] === ':id' && !seg.startsWith(':'))
  return ids.length ? JSON.stringify([f.origin, ...ids]) : null
}

function observe(f: Fact): ScopedObservation | null {
  const persona = f.actor?.trim() ?? '',
    tenant = f.actorTenant?.trim() ?? ''
  // systemic-7f3a7c1298: an unrecorded request header plane has no credential to key the principal by.
  if (!persona || !tenant || f.status === null || f.requestHeaders === null) return null
  const plane: HeaderPlane = {
    requestHeaders: f.requestHeaders,
    attestedAuthHeaders: canonicalAttestedAuthHeaders(
      f.wireCredentialProvenance?.headerNames ?? [],
    ),
  }
  const credential = credentialHeaderEntries(plane)
  const scopeId = scopeOf(f)
  if (!credential.length || scopeId === null) return null
  const { outcome } = decodeProtocolResponse(
    {
      origin: f.origin,
      method: f.method,
      path: f.pathAndQuery,
      headers: f.requestHeaders,
      body: f.rawRequestBody ?? undefined,
    },
    { status: f.status, headers: f.responseHeaders, body: f.rawResponseBody ?? undefined },
  )
  if (outcome !== 'ok' && outcome !== 'denied') return null
  return {
    seq: f.seq,
    tenant,
    scopeId,
    opKey: f.operation.operationKey,
    persona,
    allow: outcome === 'ok',
    plane,
    credential: JSON.stringify(credential),
  }
}

const cellKey = (o: ScopedObservation): string => JSON.stringify([o.tenant, o.scopeId, o.opKey])
const holderKey = (o: ScopedObservation): string =>
  JSON.stringify([o.tenant, o.persona, o.credential])

/** Resource-scoped allow / deny witnesses of every custody-bound exchange in the fact log (seq order). */
export function extractResourceScopedWitnesses(
  log: Pick<HostFactLog, 'orderedExchanges'>,
): readonly ScopedAccessWitness[] {
  const observed = log.orderedExchanges().flatMap(f => observe(f) ?? [])
  const allowsByCell = new Map<string, ScopedObservation[]>()
  /** Latest seq at which each persona + tenant + credential was allowed anywhere (post-denial liveness). */
  const lastAliveSeq = new Map<string, number>()
  for (const o of observed) {
    if (!o.allow) continue
    const cell = cellKey(o)
    ;(allowsByCell.get(cell) ?? allowsByCell.set(cell, []).get(cell)!).push(o)
    lastAliveSeq.set(holderKey(o), Math.max(lastAliveSeq.get(holderKey(o)) ?? -Infinity, o.seq))
  }
  return observed.flatMap((o): ScopedAccessWitness[] => {
    const base = { tenant: o.tenant, scopeId: o.scopeId, opKey: o.opKey, persona: o.persona }
    if (o.allow) return [{ outcome: 'allow', ...base }]
    if ((lastAliveSeq.get(holderKey(o)) ?? -Infinity) <= o.seq) return []
    const allowers = (allowsByCell.get(cellKey(o)) ?? [])
      .filter(a => a.persona !== o.persona && nonCredHeadersMatch(a.plane, o.plane))
      .map(a => a.persona)
    return allowers.length
      ? [{ outcome: 'deny', ...base, planeMatchedAllowers: [...new Set(allowers)] }]
      : []
  })
}

/** The run's resource-scoped persona order, built solely from its fact-log witnesses. */
export const scopedPersonaRankFromFactLog = (
  log: Pick<HostFactLog, 'orderedExchanges'>,
): ScopedPersonaRankPort =>
  createScopedPersonaRankPort({ witnesses: extractResourceScopedWitnesses(log) })
