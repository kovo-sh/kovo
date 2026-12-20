/** tenancy_canary stage: principal_a-baseline attribution and same-principal peer binding (pure, moved verbatim). */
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

const isHighEntropyPrivVal = (s: string): boolean =>
  s.length >= CAPABILITY_FLOOR_CHARS &&
  !/^\d+$/.test(s) &&
  new Set(s).size >= 6 &&
  !hasPeriodicBody(s) &&
  (/[^a-zA-Z]/.test(s) || s.length >= 16)

/**
 * A record leaf's structural address: the JSON array of lowercased keys from the record root, array indices erased.
 * Attribution compares leaves only by this full address, never by a bare key name, so `billing.org_id` and a top-level
 * `org_id` are distinct leaves and no key-name wordlist can decide what a leaf means.
 */
type LeafPath = string & { readonly __brand: 'RecordLeafPath' }
type RecordLeaves = ReadonlyMap<LeafPath, readonly string[]>

const recordLeaves = (rec: Record<string, unknown>): RecordLeaves => {
  const out = new Map<LeafPath, string[]>()
  const walk = (n: unknown, at: readonly string[], d: number): void => {
    if (d > 5 || !n || typeof n !== 'object') return
    if (Array.isArray(n)) {
      for (const x of n) walk(x, at, d + 1)
      return
    }
    for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
      const segs = [...at, k.toLowerCase()]
      if (typeof v === 'string' || typeof v === 'number') {
        const s = String(v).trim()
        if (!s) continue
        const path = JSON.stringify(segs) as LeafPath
        const arr = out.get(path) ?? []
        arr.push(s)
        out.set(path, arr)
      } else if (v && typeof v === 'object') walk(v, segs, d + 1)
    }
  }
  walk(rec, [], 0)
  return out
}

/**
 * The served record reproduces principal_b's baseline record when every baseline leaf address is present in it and holds
 * every value principal_b's record held there. Any divergence (a differing private field, high-entropy or not, or a
 * baseline leaf the served record lacks) marks the prober's own same-numbered record, whatever metadata (a concurrent
 * seed `created_at`) or tenant-label-coincident leaf it happens to share: it is then never principal_b's object.
 */
const reproducesBaseline = (vm: RecordLeaves, pm: RecordLeaves): boolean => {
  for (const [path, vVals] of vm) {
    const pVals = pm.get(path)
    if (!pVals || vVals.some(vv => !pVals.includes(vv))) return false
  }
  return true
}

/**
 * Attributes the probe's served object to principal_b, by leaf address and attested value only (no key-name reading).
 * Any probe leaf naming principal_a's tenant is principal_a's own object; a leaf address holding principal_b's tenant
 * on either side must agree with principal_b's baseline. A non-reflected principal_b-tenant leaf attributes it (`okT`) only
 * when principal_b's own baseline record holds principal_b's tenant at that same address: a reference principal_b's record
 * never carries there (billed-to / partner, a nested `billing.org_id`) never does. Neither attributes unless the served
 * record reproduces principal_b's baseline record (`reproducesBaseline`). Else a non-reflected high-entropy principal_b value
 * at the same address, which the prober's and anonymous responses never carried, attributes it (`okP`); values spelling
 * the principal_b id or a probe path segment never do.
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
  const vm = recordLeaves(vObj),
    pm = recordLeaves(pObj)
  let okT = false,
    okP = false
  for (const [path, pVals] of pm) {
    if (pVals.some(pv => normStr(pv) === attackerT)) return 'baseline_object_belongs_to_attacker'
    const vVals = vm.get(path) ?? []
    const victimAttested = vVals.some(v => normStr(v) === victimT)
    if (!victimAttested && !pVals.some(v => normStr(v) === victimT)) continue
    for (const pv of pVals) {
      if (vVals.length > 0 && !vVals.some(vv => normStr(vv) === normStr(pv)))
        return 'baseline_tenant_marker_mismatch'
      if (victimAttested && normStr(pv) === victimT && !hasReflectionInRequest(pf, pv)) okT = true
    }
  }
  if (!reproducesBaseline(vm, pm)) return 'baseline_victim_marker_absent'
  if (okT) return null
  const vIdLc = victimId.toLowerCase()
  const probeSegs = (pf.pathAndQuery.split(/[?#]/)[0] ?? '')
    .split('/')
    .map(s => s.trim().toLowerCase())
    .filter(s => s.length >= 4)
  for (const [path, vVals] of vm) {
    const pVals = pm.get(path)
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
  return okP ? null : 'baseline_victim_marker_absent'
}
/** A tagged principal_a baseline must be the probing principal itself (never the owner or another persona / tenant). */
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
