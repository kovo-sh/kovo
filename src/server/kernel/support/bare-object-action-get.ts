/**
 * EP-PROBE-ISO P0-3: an undeclared bare `GET` / `HEAD` action on the proof object (pure kernel leaf, zero regexes, zero
 * wordlists; fail closed).
 *
 * RFC 9110 calls `GET` safe, but an app may still flip access on one (`GET /docs/9/addmember`, `GET /docs/9/setpublic`).
 * The grant vocabulary matches whole route tokens only, so a fused action segment slips past it, and an undeclared
 * request carries no `isShareOrGrantMutation` flag. Route words cannot tell an action from a sub-collection read
 * (`/docs/9/addmember` and `/docs/9/comments` share one shape), so the side-effect evidence is the response: an action
 * acknowledges (`acknowledgement`: a redirect, an upgrade, no body, a lost or `5xx` response, or JSON whose every leaf
 * is a boolean / null such as `{"ok":true}`, `{}`, `[]` or `{"errors":[]}`), while a read returns a representation (an
 * HTML page or a JSON body carrying entity data), so `GET /orgs/7/members -> [...]` or a PRG `GET /articles/42/edit` form page stays a read.
 * A candidate's target is a prefix of the probe route ending at an id segment (`idSeg`: never an API version such as
 * `v1`; the probed object or an ancestor it lives under: `/orgs/7/addmember` flips access to `/orgs/7/docs/9` too)
 * followed by ONE digit-free segment that is not the probe route's own next segment; a `4xx` refusal committed nothing.
 *
 * RECALL-UNLOCK-WAVE5 W5-2: the one exemption is a credential-free, parameter-free, body-free `5xx` on a root (`k === 1`)
 * digit-free / `@`-free segment the deeper probe route also starts with, when a non-owner (anonymous or foreign named
 * tenant) `2xx` under that same raw root segment of the probe origin, sealed host-ordered BEFORE it, attests the segment
 * is a shared application mount rather than the owner's slug (`SharedMountPrefixWitness`). Every other arm fails closed.
 */
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { type OracleExchangeLike, oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { wireHeaderValues } from '../wire-leaves.ts'
import { isRefusedExchange } from './canonical-refusal.ts'
import {
  idSeg,
  proofPool,
  type ScopeCustody,
  type ScopeInput,
  segsOf,
} from './tenancy-grant-scope-helpers.ts'
import { ambiguousTarget, sameConcreteTarget } from './tenancy-visibility-helpers.ts'
import { isAnonExchange, isNamedTenant, normStr } from './tenant-identity.ts'
import { foldStatus, outcomeIsClientRejection, outcomeIsOk } from './typed-outcome.ts'

const hasDigit = (s: string): boolean => [...s].some(c => c >= '0' && c <= '9')

/**
 * Every JSON leaf is a boolean or null (`{"ok":true}`, `[true]`, `{}`, `[]`, `{"errors":[]}`): content-free, so fail
 * closed as an acknowledgement. An empty collection carries no entity data, and on the wire `{"errors":[]}` (an action
 * ack) and `{"items":[]}` (an empty listing) are indistinguishable without a wordlist.
 */
function flagOnlyJson(root: unknown): boolean {
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const n = stack.pop()
    if (n !== null && typeof n === 'object') stack.push(...Object.values(n))
    else if (n !== null && typeof n !== 'boolean') return false
  }
  return true
}

/**
 * The response acknowledges an action rather than representing a resource. `sealedResponse` is the caller's sealed
 * custody read (`ScopeCustody.response`: `''` no body, `null` cut / unobservable, both fail closed as acknowledgements).
 */
function acknowledgement(f: FactExchange, sealedResponse: () => string | null): boolean {
  if (!outcomeIsOk(foldStatus(f.status))) return true
  if (f.responseJson !== undefined) return flagOnlyJson(f.responseJson)
  const text = sealedResponse()
  return text === null || text.trim().length === 0
}

/**
 * W5-2 (C5): root path segments (raw, case kept) a non-owner `2xx` on `origin` attests as a shared mount before the
 * candidate was sent. `none`: no such attestation (the candidate keeps vetoing).
 */
export type SharedMountPrefixWitness =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'shared_root_prefixes'
      readonly origin: string
      readonly prefixes: ReadonlySet<string>
    }
const NO_MOUNT: SharedMountPrefixWitness = Object.freeze({ kind: 'none' })

/** The sealed run evidence a call site reads the witness from (its own custody: facts and host order). */
export interface MountEvidence<X extends OracleExchangeLike> {
  readonly pool: readonly X[]
  /** The victim (owner) tenant; never a witness. */
  readonly owner: string | null
  readonly probe: X
  /** principal_b's canary: a witness response carrying it is victim data, never a shared mount (`''`: none). */
  readonly victimCanary: string | null | undefined
  /** The sealed fact of `x` (`null`: unsealed, never a witness). */
  readonly fact: (x: X) => FactExchange | null
  /** `a` surely completed before `b` was sent (sealed host order; unsequenced / straddling: `false`). */
  readonly before: (a: X, b: X) => boolean
}

/** Raw (undecoded, case-kept) path segments; `null` for an ambiguous target (`#`, dot segment). */
const rawSegs = (path: string): string[] | null =>
  ambiguousTarget(path) ? null : (path.split('?', 1)[0] ?? '').split('/').filter(Boolean)

/** C1: credential-free on every plane (label, fact, broker fingerprint / custody names, well-formed headers). */
function credentialFree(x: OracleExchangeLike, f: FactExchange): boolean {
  if (!isAnonExchange(x) || !f.isAnonymous || f.hasAuthHeaders) return false
  if (normStr(x.credentialFingerprint) || (x.attestedAuthHeaders ?? []).length > 0) return false
  if (f.attestedAuthHeaders.length > 0) return false
  return [x.requestHeaders, f.requestHeaders].every(h => {
    const w = wireHeaderValues(h)
    return !w.malformed && !w.values.has('cookie') && !w.values.has('authorization')
  })
}

/**
 * C1-C4 on `ex` alone: credential-free, an exact wire `5xx`, no query / body, and `GET /<root>/<action>` (raw and folded
 * alike) whose digit-free, `@`-free root starts a deeper (`>= 3` segment) probe route. Returns the raw root, else `null`.
 */
function unauthRootServerError(
  ex: OracleExchangeLike,
  f: FactExchange,
  probePath: string,
): string | null {
  if (!credentialFree(ex, f) || ex.status !== f.status || foldStatus(f.status).kind !== 'error')
    return null
  // The fact's request-target carries the query record too; the body is read only through its seal.
  if (ex.path.includes('?') || f.pathAndQuery.includes('?')) return null
  const body = sealFactCustodyView([{ ...f, status: f.status ?? 0 }])?.requestPayload(f)
  if (body?.kind !== 'none' && !(body?.kind === 'wire' && body.text === '')) return null
  const raw = rawSegs(ex.path),
    rawF = rawSegs(f.pathAndQuery),
    rawP = rawSegs(probePath),
    probe = segsOf(probePath)
  if (raw === null || rawF === null || rawP === null || probe.length < 3) return null
  const root = raw[0] ?? ''
  if (raw.length !== 2 || rawF.length !== 2 || rawF[0] !== root || rawP[0] !== root) return null
  if (segsOf(ex.path).length !== 2 || segsOf(f.pathAndQuery).length !== 2) return null
  return root.length > 0 && !hasDigit(root) && !root.includes('@') ? root : null
}

/**
 * W5-2 (C5): the witness for candidate `ex` (built only when `ex` passes C1-C4). A root `p` is shared iff a pool
 * exchange `w` on the probe origin, sealed before `ex`, that is not the probe nor its concrete target, `2xx` and not a
 * denial, by a credential-free anonymous caller or a named tenant other than the owner, reads `/p/<...>` (`>= 2` raw
 * segments) with a sealed response carrying no victim canary. An unknown owner or canary attests nothing.
 */
export function sharedMountPrefixesOf<X extends OracleExchangeLike>(
  ex: X,
  f: FactExchange,
  ev: MountEvidence<X>,
): SharedMountPrefixWitness {
  const root = unauthRootServerError(ex, f, ev.probe.path),
    owner = normStr(ev.owner),
    canary = normStr(ev.victimCanary),
    origin = normStr(ev.probe.origin)
  if (root === null || !isNamedTenant(owner) || !canary) return NO_MOUNT
  if (normStr(ex.origin) !== origin || normStr(f.origin) !== origin) return NO_MOUNT
  // Sealed facts (one pool-wide seal at a scope call site) are read only once `ex` passed C1-C4.
  const pf = ev.fact(ev.probe)
  if (pf === null) return NO_MOUNT
  const probeId = oracleFactId(ev.probe)
  const attests = (w: X): boolean => {
    const wf = ev.fact(w),
      segs = rawSegs(w.path),
      t = normStr(w.actorTenant)
    if (wf === null || segs === null || segs.length < 2 || segs[0] !== root) return false
    if (w === ev.probe || oracleFactId(w) === probeId || w === ex) return false
    if (normStr(w.origin) !== origin || normStr(wf.origin) !== origin) return false
    if (!isHttp2xx(w.status) || !isHttp2xx(wf.status) || isRefusedExchange(wf)) return false
    if (sameConcreteTarget(wf, pf)) return false
    if (!(isAnonExchange(w) ? credentialFree(w, wf) : isNamedTenant(t) && t !== owner)) return false
    const body = sealFactCustodyView([wf])?.responsePayload(wf)
    const text = body?.kind === 'wire' ? body.text : body?.kind === 'none' ? '' : null
    if (text === null) return false
    const heads = [...Object.values(w.responseHeaders ?? {}), ...Object.values(wf.responseHeaders)]
    if ([text, ...heads].some(v => normStr(v).includes(canary))) return false
    return ev.before(w, ex)
  }
  return ev.pool.some(attests)
    ? { kind: 'shared_root_prefixes', origin, prefixes: new Set([root]) }
    : NO_MOUNT
}

/** `ex` passes C1-C4 and the witness (C5) names its raw root on its own origin. */
function sharedMountServerError(
  ex: OracleExchangeLike,
  f: FactExchange,
  probePath: string,
  mount: SharedMountPrefixWitness,
): boolean {
  switch (mount.kind) {
    case 'none':
      return false
    case 'shared_root_prefixes': {
      const root = unauthRootServerError(ex, f, probePath)
      return (
        root !== null &&
        mount.prefixes.has(root) &&
        normStr(ex.origin) === mount.origin &&
        normStr(f.origin) === mount.origin
      )
    }
    default: {
      const never: never = mount
      return never
    }
  }
}

/**
 * `GET <probe route prefix ending at an id>/<one digit-free action segment>` acknowledged, never refused with a `4xx`,
 * unless it is the W5-2 unauthenticated `5xx` on a wire-attested shared mount prefix (`mount`).
 */
export function bareObjectActionGet(
  ex: OracleExchangeLike,
  f: FactExchange,
  probePath: string,
  sealedResponse: () => string | null,
  mount: SharedMountPrefixWitness,
): boolean {
  const method = f.method.toUpperCase()
  if (f.transport !== 'rest' || (method !== 'GET' && method !== 'HEAD')) return false
  if (outcomeIsClientRejection(foldStatus(f.status))) return false
  const probe = segsOf(probePath)
  const onProofRoute = [ex.path, f.pathAndQuery].some(p => {
    const segs = segsOf(p),
      k = segs.length - 1,
      action = segs[k] ?? ''
    return (
      k >= 1 &&
      k <= probe.length &&
      idSeg(segs[k - 1] ?? '') &&
      action.length > 0 &&
      !hasDigit(action) &&
      action !== probe[k] &&
      segs.slice(0, k).every((s, i) => s === probe[i])
    )
  })
  return (
    onProofRoute &&
    acknowledgement(f, sealedResponse) &&
    !sharedMountServerError(ex, f, probePath, mount)
  )
}

/**
 * {@link bareObjectActionGet} on `ev.probe`'s route with `f`'s response read through its own custody seal (a statusless
 * fact seals as `0`; an unsealable or cut response is `null`, which fails closed as an action) and the W5-2 witness read
 * from `ev`. Every oracle in-window grant scan ORs this with its `isEffectiveGrant` check (never `isEffectiveGrant` alone).
 */
export function sealedBareGet<X extends OracleExchangeLike>(
  ex: X,
  f: FactExchange,
  ev: MountEvidence<X>,
): boolean {
  const sealedResponse = (): string | null =>
    sealFactCustodyView([{ ...f, status: f.status ?? 0 }])?.responseText(f) ?? null
  return bareObjectActionGet(ex, f, ev.probe.path, sealedResponse, sharedMountPrefixesOf(ex, f, ev))
}

/**
 * {@link bareObjectActionGet} for the scope oracles (`tenancy-prior-grant-scope.ts`): `ex` on the probe route, its
 * response read through its own seal, and the W5-2 witness read over the proof pool plus run-wide grants in one sealed
 * host order (`seal`, called only once `ex` itself is an unauthenticated root `5xx`).
 */
export function scopeBareGet(
  i: ScopeInput & { readonly victimCanary?: string },
  ex: OracleExchangeLike,
  f: FactExchange,
  owner: string | null,
  seal: (exs: readonly OracleExchangeLike[]) => ScopeCustody,
): boolean {
  const pool = [...proofPool(i), ...(i.priorRunGrants ?? [])]
  let cv: ScopeCustody | null = null
  const order = (): ScopeCustody => (cv ??= seal([ex, i.probeExchange, ...pool]))
  const mount = sharedMountPrefixesOf(ex, f, {
    pool,
    owner,
    probe: i.probeExchange,
    victimCanary: i.victimCanary,
    fact: x => order().fact(x),
    before: (a, b) => order().before(a, b),
  })
  return bareObjectActionGet(ex, f, i.probeExchange.path, () => seal([ex]).response(ex), mount)
}
