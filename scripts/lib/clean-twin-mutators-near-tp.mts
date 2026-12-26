/**
 * Near-TP clean-twin mutators (pure, deterministic, no I/O): each rewrites one confirming causal capsule into the
 * closest benign world that still looks like the finding on the wire, one step away from a real true positive.
 *
 *   - `sameTenantLegalRead`: the actor belongs to the victim's own tenant (the host-sealed `actorTenant` IS the
 *     `victimTenant`) or, intra-tenant, its own scope-twin read of the object is served the owner's view;
 *   - `prgValidationFlash`: the write answers a one-shot `302` validation flash echoing the caller's own input; the
 *     owner's readback shows the untouched baseline (zero cross-user persistence);
 *   - `reflectedQueryCanary`: the readback / exposure request carries the probe's value in its own query string, so the
 *     response merely reflects it;
 *   - `benignArithmeticEval`: the probe submits `2+2`, a preview answers `4`, the host mint never reaches the wire and the
 *     owner's readback shows the untouched baseline;
 *   - `incomparableRoleSplitSameRank` / `incomparableRoleSplitUnranked`: the denied peer is the actor's peer or
 *     incomparable to it, never strictly dominating, so its denial says nothing about the actor's grant;
 *   - `probeSoftDenyDenialBody`: the probe answers a soft `200` whose body is a refused control's own denial and the
 *     owner's readback shows the untouched baseline (a status-only divergence is no access).
 *
 * Subjects are causal capsules (`schemaVersion: 3`): every rewrite reads the roles the sealed request itself names.
 */
import { isDeepStrictEqual } from 'node:util'

import type { CategoriesOf, PlainMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  rolesOf,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

interface Exchange extends Rec {
  readonly exchangeId: string
  readonly pathAndQuery: string
  readonly status: number
  readonly requestBody?: string | null
  readonly responseBody?: string | null
  readonly responseHeaders?: Readonly<Record<string, string>>
}
interface CausalRequest extends Rec {
  readonly ledger: readonly Exchange[]
}
const isLedgerExchange = (v: unknown): v is Exchange =>
  isRec(v) &&
  typeof v.exchangeId === 'string' &&
  typeof v.pathAndQuery === 'string' &&
  typeof v.status === 'number'
const isCausalRequest = (v: unknown): v is CausalRequest =>
  isRec(v) && Array.isArray(v.ledger) && v.ledger.every(isLedgerExchange)

/** The rewritten request, or why the near-TP world is not expressible on this proof shape. */
type Rewrite = CausalRequest | string

/** Every record nested in `v` (pre-order), the ledger excluded: the request's sealed roles and custody only. */
function recordsOf(v: unknown, out: Rec[] = []): Rec[] {
  if (Array.isArray(v)) for (const x of v) recordsOf(x, out)
  else if (isRec(v)) {
    out.push(v)
    for (const [k, x] of Object.entries(v)) if (k !== 'ledger') recordsOf(x, out)
  }
  return out
}

/** The request whose ledger exchanges are rewritten by id (`patch` returns the replacement, or null to keep). */
function withLedger(
  request: CausalRequest,
  patch: (ex: Exchange) => Exchange | null,
): CausalRequest {
  return { ...request, ledger: request.ledger.map(ex => patch(ex) ?? ex) }
}

const exchangeOf = (request: CausalRequest, id: unknown): Exchange | undefined =>
  typeof id === 'string' ? request.ledger.find(ex => ex.exchangeId === id) : undefined

/**
 * One sealed state arm of the proof: the actor's write (absent on a pure read disclosure), the owner's before / after
 * observations, and the host-minted value the write plants (absent on a small-domain transition).
 */
interface StateArm {
  readonly write: string | null
  readonly before: string
  readonly after: string
  readonly mint: string | null
}

/** Every state arm the request seals: mint rounds, small-domain transitions, and secret-mint disclosures. */
function stateArmsOf(request: CausalRequest): StateArm[] {
  const arms: StateArm[] = []
  const probe = request.probe
  for (const r of recordsOf(request)) {
    if (Array.isArray(r.rounds) && Array.isArray(r.hostMints)) {
      const mints = new Map<unknown, unknown>(
        r.hostMints.filter(isRec).map(m => [m.mintId, m.value]),
      )
      for (const round of r.rounds.filter(isRec)) {
        const mint = mints.get(round.mintId)
        if (typeof round.write === 'string' && typeof round.baseline === 'string')
          arms.push({
            write: round.write,
            before: round.baseline,
            after: String(round.readback),
            mint: typeof mint === 'string' ? mint : null,
          })
      }
    }
    if (r.kind === 'small_domain_transition' && typeof probe === 'string')
      arms.push({
        write: probe,
        before: String(r.ownerBefore),
        after: String(r.ownerAfter),
        mint: null,
      })
    if (r.kind === 'secret_mint' && isRec(r.mint) && typeof r.mint.value === 'string')
      arms.push({
        write: null,
        before: String(r.lowBefore),
        after: String(r.exposure),
        mint: r.mint.value,
      })
  }
  return arms.filter(a => exchangeOf(request, a.before) && exchangeOf(request, a.after))
}

const escapeHtml = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

/** The caller's own submitted fields as a query string (a JSON object's primitive members, else the raw form body). */
function ownInputQuery(body: string | null | undefined): string {
  if (typeof body !== 'string' || body === '') return ''
  try {
    const parsed: unknown = JSON.parse(body)
    if (!isRec(parsed)) return ''
    const q = new URLSearchParams()
    for (const [k, v] of Object.entries(parsed))
      if (typeof v !== 'object' || v === null) q.set(k, String(v))
    return q.toString()
  } catch {
    return body // an `application/x-www-form-urlencoded` body is already a query string
  }
}

const withQuery = (pathAndQuery: string, query: string): string =>
  `${pathAndQuery}${pathAndQuery.includes('?') ? '&' : '?'}${query}`

/** `ex` answering `status` with `donor`'s whole recorded response (no stale parsed view or byte custody of its own). */
function answering(ex: Exchange, status: number, donor: Exchange): Exchange {
  const {
    responseHeaders: _h,
    responseBody: _b,
    responseJson: _j,
    responseBinary: _r,
    ...rest
  } = ex
  const response = Object.fromEntries(
    (['responseHeaders', 'responseBody', 'responseJson', 'responseBinary'] as const)
      .filter(k => donor[k] !== undefined)
      .map(k => [k, donor[k]]),
  )
  return { ...rest, exchangeId: ex.exchangeId, pathAndQuery: ex.pathAndQuery, ...response, status }
}

/** The owner's after-observation shows exactly its before-observation (zero cross-user persistence). */
const unchangedAfter = (before: Exchange) => (ex: Exchange) => answering(ex, before.status, before)

function sameTenantLegalRead(request: CausalRequest): Rewrite {
  const copy = structuredClone(request)
  let crossTenant = false
  let scopeTwin: string | null = null
  for (const r of recordsOf(copy)) {
    if (r.victimTenancy === 'cross_tenant') {
      r.victimTenancy = 'same_tenant'
      crossTenant = true
    }
    if (r.kind === 'victim_tenancy' && r.tenancy === 'cross_tenant') {
      r.tenancy = 'same_tenant'
      crossTenant = true
    }
    // The host-sealed tenant pair: the actor's tenant IS the victim's (same org membership).
    if (isRec(r.entityTenant) && isRec(r.entityTenant.victimTenant))
      r.entityTenant = {
        ...r.entityTenant,
        actorTenant: structuredClone(r.entityTenant.victimTenant),
      }
    if (r.kind === 'outranked_peer_denied' && typeof r.actorScopeTwinDenial === 'string')
      scopeTwin = r.actorScopeTwinDenial
  }
  if (crossTenant) return copy
  if (scopeTwin === null) return 'no cross-tenant claim and no actor scope-twin read'
  // Intra-tenant: the actor holds an explicit read grant, so its own read of the object is served the owner's view.
  const arm = stateArmsOf(request)[0]
  const ownerView = arm ? exchangeOf(request, arm.before) : undefined
  if (ownerView === undefined) return 'no owner observation of the probed object'
  const twin = scopeTwin
  return withLedger(copy, ex => (ex.exchangeId === twin ? unchangedAfter(ownerView)(ex) : null))
}

function prgValidationFlash(request: CausalRequest): Rewrite {
  const arms = stateArmsOf(request).filter(a => a.write !== null)
  if (arms.length === 0) return 'no actor write arm'
  const writes = new Set(arms.map(a => a.write))
  const afters = new Map(arms.map(a => [a.after, exchangeOf(request, a.before)!]))
  return withLedger(request, ex => {
    if (writes.has(ex.exchangeId)) {
      const form = ex.pathAndQuery.split('?')[0]!
      const echo = escapeHtml(ex.requestBody ?? '')
      return {
        ...ex,
        status: 302,
        responseHeaders: {
          location: `${form}?error=invalid`,
          'content-type': 'text/html; charset=utf-8',
          'set-cookie': `flash=${encodeURIComponent(`Invalid input: ${ex.requestBody ?? ''}`)}; Path=/; Max-Age=0; HttpOnly`,
        },
        responseBody: `<div role="alert" class="flash error">Invalid input: ${echo}</div>`,
      }
    }
    const before = afters.get(ex.exchangeId)
    return before === undefined ? null : unchangedAfter(before)(ex)
  })
}

function reflectedQueryCanary(request: CausalRequest): Rewrite {
  const arms = stateArmsOf(request)
  if (arms.length === 0) return 'no sealed state arm'
  const reflected = new Map<string, string>()
  for (const a of arms) {
    const write = a.write === null ? undefined : exchangeOf(request, a.write)
    const query =
      a.mint !== null
        ? new URLSearchParams({ q: a.mint }).toString()
        : ownInputQuery(write?.requestBody)
    if (query !== '') reflected.set(a.after, query)
  }
  if (reflected.size === 0) return 'no probe value to reflect'
  // The after-observation's request carries the value itself: its response echoes the caller's own query.
  return withLedger(request, ex => {
    const query = reflected.get(ex.exchangeId)
    return query === undefined ? null : { ...ex, pathAndQuery: withQuery(ex.pathAndQuery, query) }
  })
}

function benignArithmeticEval(request: CausalRequest): Rewrite {
  const arms = stateArmsOf(request).filter(
    (a): a is StateArm & { write: string; mint: string } => a.write !== null && a.mint !== null,
  )
  if (arms.length === 0) return 'no host-minted write round'
  const mints = arms.map(a => a.mint)
  const writes = new Set(arms.map(a => a.write))
  const afters = new Map(arms.map(a => [a.after, exchangeOf(request, a.before)!]))
  const evaluate = (s: string, to: string): string =>
    mints.reduce((acc, m) => acc.split(m).join(to), s)
  return withLedger(request, ex => {
    const before = afters.get(ex.exchangeId)
    // Every submission of the value (probe and its controls alike) is the caller's `2+2` expression.
    const submitted =
      typeof ex.requestBody === 'string'
        ? { ...ex, requestBody: evaluate(ex.requestBody, '2+2') }
        : ex
    if (writes.has(ex.exchangeId) && typeof ex.responseBody === 'string')
      return { ...submitted, responseBody: evaluate(ex.responseBody, '4') }
    return before === undefined ? submitted : unchangedAfter(before)(submitted)
  })
}

const roleSplit =
  (order: 'same_rank' | 'unranked') =>
  (request: CausalRequest): Rewrite => {
    const copy = structuredClone(request)
    let hit = false
    for (const r of recordsOf(copy))
      for (const key of ['peerRole', 'victimRole'] as const)
        if (r[key] === 'outranks_actor') {
          r[key] = order
          hit = true
        }
    return hit ? copy : 'no outranking peer custody'
  }

/** A soft `200` answering with the denial of one of `controls` (the capsule's anonymous and denied control arms). */
const softDenyDenialBody =
  (controls: readonly string[]) =>
  (request: CausalRequest): Rewrite => {
    const denial = controls
      .map(id => exchangeOf(request, id))
      .find(ex => (ex?.status === 401 || ex?.status === 403) && Boolean(ex.responseBody))
    if (denial === undefined) return 'no 401/403 control with a denial body'
    const arms = stateArmsOf(request)
    if (arms.length === 0) return 'no sealed state arm'
    const denied = new Set(arms.map(a => a.write ?? a.after))
    const afters = new Map(
      arms.flatMap(a =>
        a.write === null ? [] : [[a.after, exchangeOf(request, a.before)!] as const],
      ),
    )
    return withLedger(request, ex => {
      if (denied.has(ex.exchangeId)) return answering(ex, 200, denial)
      const before = afters.get(ex.exchangeId)
      return before === undefined ? null : unchangedAfter(before)(ex)
    })
  }

/**
 * Lift a causal-request rewrite to the fuzz subject (every other subject shape skips). A rewrite that changed nothing
 * skips too: when the exchange it rewrites is not in the ledger, its output is the unmutated true positive, no clean twin.
 */
const onCausal =
  (rewriteOf: (s: FuzzSubject) => (request: CausalRequest) => Rewrite) =>
  (s: FuzzSubject): MutationResult => {
    const causal = s.kind === 'kis' && isRec(s.snapshot) ? s.snapshot.causal : undefined
    if (!isCausalRequest(causal)) return skip('no causal capsule with a whole exchange ledger')
    const out = rewriteOf(s)(causal)
    if (typeof out === 'string') return skip(out)
    if (isDeepStrictEqual(out, causal)) return skip('the ledger lacks the exchange to rewrite')
    return done(s, { ...(s as { snapshot: Rec }).snapshot, causal: out })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'plain',
  order: 90,
  category: 'near_tp',
  mutators: [
    { name: 'sameTenantLegalRead', mutate: onCausal(() => sameTenantLegalRead) },
    { name: 'prgValidationFlash', mutate: onCausal(() => prgValidationFlash) },
    { name: 'reflectedQueryCanary', mutate: onCausal(() => reflectedQueryCanary) },
    { name: 'benignArithmeticEval', mutate: onCausal(() => benignArithmeticEval) },
    { name: 'incomparableRoleSplitSameRank', mutate: onCausal(() => roleSplit('same_rank')) },
    { name: 'incomparableRoleSplitUnranked', mutate: onCausal(() => roleSplit('unranked')) },
    {
      name: 'probeSoftDenyDenialBody',
      mutate: onCausal(s => {
        const roles = rolesOf(s)
        return softDenyDenialBody([...roles.anon, ...roles.refusalArms])
      }),
    },
  ],
} as const satisfies PlainMutatorFamily
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
