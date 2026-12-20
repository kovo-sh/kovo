import { isHttp2xx } from '../fact-graph/predicates.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  requestJsonOf,
  type ScopeCtx,
  type ScopeCustody,
  type ScopeInput,
} from './tenancy-grant-scope-helpers.ts'
import { isMethodOverridden } from './tenancy-visibility-helpers.ts'
import { normStr } from './tenant-identity.ts'
import { isHighEntropyTenancyCanary } from './value-provenance.ts'

const SETUP_BODY_MAX_DEPTH = 32 // kovo-cap: physical: JSON recursion ceiling; a deeper body is never exempt (fail closed)

/** The oracle's share / grant classifier (`isShareOrGrantFact`), passed in: support never imports an oracle. */
type ShareOrGrantPort = (
  f: FactExchange,
  explicitFlag: boolean | undefined,
  includeResponse: boolean,
  victimId: string | null,
  dflt: ReadonlySet<string> | null,
  canary: string | null,
  scopes: readonly string[],
) => boolean

/**
 * `a` (the settling setup's sealed JSON request) and `b` (the earlier one) are the same document except that every leaf
 * where `a` sends the principal_b canary `canary`, `b` sends a distinct high-entropy tenancy canary (an earlier round's own
 * mint); at least one such swap. Any other difference (key set, array length, scalar, type, depth) fails closed.
 */
function canarySwapped(a: unknown, b: unknown, canary: string, d = 0): 'same' | 'swapped' | null {
  if (d > SETUP_BODY_MAX_DEPTH) return null
  if (typeof a === 'string' && normStr(a) === canary)
    return typeof b === 'string' && isHighEntropyTenancyCanary(b) && normStr(b) !== canary
      ? 'swapped'
      : null
  if (a === null || typeof a !== 'object' || b === null || typeof b !== 'object')
    return Object.is(a, b) ? 'same' : null
  if (Array.isArray(a) !== Array.isArray(b)) return null
  const ka = Object.keys(a).sort(),
    kb = Object.keys(b).sort()
  if (ka.length !== kb.length || ka.some((k, n) => k !== kb[n])) return null
  let out: 'same' | 'swapped' = 'same'
  for (const k of ka) {
    const r = canarySwapped(
      (a as Record<string, unknown>)[k],
      (b as Record<string, unknown>)[k],
      canary,
      d + 1,
    )
    if (r === null) return null
    if (r === 'swapped') out = r
  }
  return out
}

/**
 * RSR-W1 #12b (`outsideGrantVetoes`, run-wide arm): is run-wide `ex` an earlier round's copy of the settling proof's own
 * owner setup POST, so the effective grant `isEffectiveGrant` reads on it (an own-tenant member cap on the shared
 * container prefix) grants nothing the settling setup itself does not? ALL of: a foreign prober; `ex` is a non-refused
 * POST (no verb override) by the setup's owner persona and tenant, never the prober persona / credential, on the setup's
 * byte-identical request target; host order seals `ex` complete before the setup was sent; both requests are lossless JSON
 * identical but for the principal_b canary leaves `ex` fills with its own distinct host-format canary; and once own-tenant
 * caps are scoped out, `ex` is no share / grant at all (an explicit grant flag never is). Every other grant, principal,
 * route, body, order or unreadable plane keeps vetoing (fail closed).
 */
export function isPriorRoundSetupGrant(
  i: ScopeInput & { readonly victimCanary?: string },
  ex: OracleExchangeLike,
  cv: ScopeCustody,
  ctx: ScopeCtx,
  owner: string | null,
  shareOrGrant: ShareOrGrantPort,
): boolean {
  const setup = i.victimSetupExchange,
    canary = normStr(i.victimCanary),
    tenant = normStr(owner),
    probe = i.probeExchange
  if (!setup || setup === ex || !canary || !tenant || !ctx.proberForeign) return false
  if (ex.isShareOrGrantMutation === true) return false
  const persona = normStr(setup.actorPersona)
  if (!persona || normStr(ex.actorPersona) !== persona || normStr(probe.actorPersona) === persona)
    return false
  if (normStr(ex.actorTenant) !== tenant || normStr(setup.actorTenant) !== tenant) return false
  const fp = probe.credentialFingerprint ?? null
  if (fp !== null && (ex.credentialFingerprint === fp || setup.credentialFingerprint === fp))
    return false
  const [fx, fs] = [cv.fact(ex), cv.fact(setup)]
  if (![fx, fs].every(f => f.method.toUpperCase() === 'POST' && !isMethodOverridden(f)))
    return false
  if (!isHttp2xx(fx.status) || !isHttp2xx(fs.status) || fx.transport !== fs.transport) return false
  // One bound operation (origin, transport, method, route) on the byte-identical request target.
  const sameTarget =
    bindEvidence([operationRequirement(fs, fx)]).bound && fx.pathAndQuery === fs.pathAndQuery
  if (!sameTarget || !cv.before(ex, setup)) return false
  const [rx, rs] = [requestJsonOf(ex, cv), requestJsonOf(setup, cv)]
  if (rx === null || rs === null || rx.form !== undefined || rs.form !== undefined) return false
  if (rx.json === undefined || rs.json === undefined) return false
  if (canarySwapped(rs.json, rx.json, canary) !== 'swapped') return false
  return !shareOrGrant(fx, undefined, false, null, null, null, [tenant])
}
