/** tenancy_canary stage: attacker-baseline attribution and same-principal peer binding (pure, moved verbatim). */
import { hasPeriodicBody, rawResponseContainsCanary } from './tenancy-secondary-fk.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { TenancyCanaryExchange } from '../support/tenancy-types.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import { CAPABILITY_FLOOR_CHARS } from '../support/tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import { servedCustodyMayHold } from './tenancy-visibility.ts'
import { hasReflectionInRequest } from '../fact-graph/predicates.ts'
// C-BIND-2G: this stage selects nothing on its own; the tenancy-canary.ts sites that cite its picks bind them
// through `bindEvidence`. New kernel oracle files import the binding module (evidence-binding coverage guard).
import type { RecordedRequest } from '../support/evidence-binding.ts'

const TENANT_MARKER_RE =
  /^(?:org|org_?id|organization|organization_?id|tenant|tenant_?id|workspace|workspace_?id|account_?id|owner_?tenant)$/i

// Generic record metadata (ids, timestamps, etags, hrefs, type / version tags) is never victim-private: concurrent
// seeding gives two tenants' records identical values, so such a leaf can never attribute the served object (`okP`).
const NON_PRIV_META_RE =
  /^(?:id|uuid|(?:resource|object|record|entity|item)_?id|ok|status|type|kind|version|(?:created|updated)_?at|ts|timestamp|etag|href|url|path|link)$/i
const isHighEntropyPrivVal = (s: string): boolean =>
  s.length >= CAPABILITY_FLOOR_CHARS &&
  !/^\d+$/.test(s) &&
  new Set(s).size >= 6 &&
  !hasPeriodicBody(s) &&
  (/[^a-zA-Z]/.test(s) || s.length >= 16)
/**
 * Attributes the probe's served object to the victim. Any probe leaf naming the attacker's tenant is the attacker's own
 * object; a tenant-ownership key (or any key holding the victim's tenant on either side) must agree with the victim's
 * baseline. Only a non-reflected victim-tenant value under a tenant-ownership key, top-level in the served record or
 * attested by the victim's baseline, attributes it (`okT`): a leaf that merely references the victim tenant (billed-to /
 * partner, or a nested `billing.org_id`) never does. Else a non-reflected high-entropy victim value
 * outside generic record metadata, which the prober's and anonymous responses never carried, attributes it (`okP`);
 * values spelling the victim id or a probe path segment never do.
 */
export function verifyBaselineAttribution(
  vObj: Record<string, unknown>,
  pObj: Record<string, unknown>,
  pf: FactExchange,
  victimT: string,
  attackerT: string,
  allAttAndAnon: readonly TenancyCanaryExchange[],
  victimId: string,
): string | null {
  const walk = (n: unknown, out: Map<string, string[]>, d = 0): void => {
    if (d > 5 || !n || typeof n !== 'object') return
    if (Array.isArray(n)) {
      for (const x of n) walk(x, out, d + 1)
      return
    }
    for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
      if (typeof v === 'string' || typeof v === 'number') {
        const s = String(v).trim(),
          lk = k.toLowerCase()
        if (s) {
          const arr = out.get(lk) ?? []
          arr.push(s)
          out.set(lk, arr)
        }
      } else if (v && typeof v === 'object') walk(v, out, d + 1)
    }
  }
  const vm = new Map<string, string[]>(),
    pm = new Map<string, string[]>()
  walk(vObj, vm)
  walk(pObj, pm)
  let okT = false,
    okP = false
  // The flattened walk erases nesting: a nested ownership-named leaf (`billing.org_id`) may reference another record.
  // Only a top-level leaf of the served record, or one the victim's baseline itself attests, attributes it (`okT`).
  const topPm = new Map<string, string[]>()
  walk(
    Object.fromEntries(Object.entries(pObj).filter(([, v]) => !v || typeof v !== 'object')),
    topPm,
  )
  for (const [k, pVals] of pm.entries()) {
    if (pVals.some(pv => normStr(pv) === attackerT)) return 'baseline_object_belongs_to_attacker'
    const vVals = vm.get(k) ?? []
    const ownershipKey = TENANT_MARKER_RE.test(k)
    if (!ownershipKey && ![...vVals, ...pVals].some(v => normStr(v) === victimT)) continue
    const attested = [...(topPm.get(k) ?? []), ...vVals].some(v => normStr(v) === victimT)
    for (const pv of pVals) {
      if (vVals.length > 0 && !vVals.some(vv => normStr(vv) === normStr(pv)))
        return 'baseline_tenant_marker_mismatch'
      if (ownershipKey && attested && normStr(pv) === victimT && !hasReflectionInRequest(pf, pv))
        okT = true
    }
  }
  const vIdLc = victimId.toLowerCase()
  const probeSegs = (pf.pathAndQuery.split(/[?#]/)[0] ?? '')
    .split('/')
    .map(s => s.trim().toLowerCase())
    .filter(s => s.length >= 4)
  for (const [k, vVals] of vm.entries()) {
    if (NON_PRIV_META_RE.test(k)) continue
    const pVals = pm.get(k)
    if (!pVals) continue
    for (const vv of vVals) {
      const vlc = vv.toLowerCase()
      if (
        boundedContains(vv, victimId) ||
        vlc.includes(vIdLc) ||
        probeSegs.some(seg => vlc.includes(seg))
      )
        continue
      if (
        isHighEntropyPrivVal(vv) &&
        pVals.includes(vv) &&
        !hasReflectionInRequest(pf, vv) &&
        !allAttAndAnon.some(b => servedCustodyMayHold(b, vv) ?? rawResponseContainsCanary(b, vv))
      )
        okP = true
    }
  }
  return okT || okP ? null : 'baseline_victim_marker_absent'
}
/** A tagged attacker baseline must be the probing principal itself (never the owner or another persona / tenant). */
export const baselineNotProber = (
  b: TenancyCanaryExchange | undefined,
  probe: TenancyCanaryExchange,
) =>
  !!b &&
  (isAnonExchange(probe)
    ? !isAnonExchange(b)
    : isAnonExchange(b) ||
      normStr(b.actorTenant) !== normStr(probe.actorTenant) ||
      normStr(b.actorPersona) !== normStr(probe.actorPersona))
