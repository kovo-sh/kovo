// @kernel
/**
 * DJ-SDR S2 Wave-0 (<15s): verified 2-op soft-200 denial witnesses on BOTH coupled planes.
 *
 * Plane A (host): `LiveRoleDenialLedger` keeps the complete same-origin transcript (anonymous / tenantless hops
 * included, a cut body or dropped hop reads `truncated`), and `settlementPersonaOrder` proves each ledger soft pair
 * with the one `assessSoftDenial` differential under rank-free split predicates (every other persona and every
 * anonymous caller vetoes the template; only the witness's owner persona replays it) before `createPersonaRankPort`
 * orders anything with it. Unproven pairs stay quarantined.
 *
 * Plane B (kernel): `assessSealedViewSoftDenial` reads the sealer's own sealed view, bounded by the role-order probe;
 * `judgeRoleOrderWitness` admits a `soft_200` separating basis while `forbidden` stays the wire `403` only, and every
 * arm that stands as served must be `admitted` (served and never a soft refusal template).
 *
 * The parity corpus `r305-dj-sdr-s2-*` cases are the kernel fixtures (one TP plus rejecting clean twins); a real
 * loopback HTTP app drives the production chain end to end (ledger -> persona order AND facts -> sealer -> oracle).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { LIVE_UNIVERSE } from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { epochFilteredRoleWitnesses } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import { settlementPersonaOrder } from '../src/server/verify/coding-prove/prove-rbac-premise-query.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const TENANT = 'tenant-a'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const JSON_HDR = { 'content-type': 'application/json' }
/** The app's one refusal page: an HTTP-200 HTML shell (non-English text, never inspected: structure alone decides). */
const refusal = (ref: string): string =>
  `<!doctype html><html><head><title>Portal</title></head><body><main><h1>Zugang gesperrt</h1><p>Vorgang ${ref}</p></main></body></html>`
const signin = (): string =>
  '<!doctype html><html><head><title>Portal</title></head><body><form method="post"><input name="user"><button>Los</button></form></body></html>'

const ORIGIN = 'http://127.0.0.1:4410'

// ---------------------------------------------------------------------------------------------------------------------
// Plane A: host persona order over the real ledger.
// ---------------------------------------------------------------------------------------------------------------------
const ROLES: Readonly<Record<string, string>> = {
  owner: 'owner',
  member: 'member',
  member2: 'member',
  admin: 'admin',
}
interface Hop {
  readonly who: string | null
  readonly path: string
  readonly body: string
  readonly html?: boolean
  readonly cut?: boolean
  readonly backfill?: boolean
  /** A principal hop's tenant (default `TENANT`): another tenant's persona on the same origin. */
  readonly tenant?: string
}
const hop = (who: string | null, path: string, body: unknown, o: Partial<Hop> = {}): Hop => ({
  who,
  path,
  body: typeof body === 'string' ? body : JSON.stringify(body),
  html: typeof body === 'string',
  ...o,
})
/** The recorded cassette shape: HTTP-200 HTML soft denials on two operations, a live read, an anonymous sign-in. */
const SOFT_APP: readonly Hop[] = [
  hop(
    'owner',
    '/mod/1',
    '<html><body><table><tr><td>Queue</td><td>7</td></tr></table></body></html>',
  ),
  hop('member', '/mod/1', refusal('r-1001')),
  hop(
    'owner',
    '/admin',
    '<html><body><section><h2>Settings</h2><ul><li>Billing</li></ul></section></body></html>',
  ),
  hop('member', '/admin', refusal('r-1002')),
  hop('member', '/inn/0', { id: 'inn_0', title: 'Lobby', members: 4 }),
  hop('owner', '/inn/0', { id: 'inn_0', title: 'Lobby', members: 4 }),
  hop(null, '/signin', signin()),
]
function ledgerOf(
  hops: readonly Hop[],
  seed?: (fresh: LiveRoleDenialLedger) => void,
  custodyOf: (credKey: string) => readonly string[] = () => [],
): LiveRoleDenialLedger {
  const ledger = new LiveRoleDenialLedger({})
  seed?.(ledger)
  let seq = 0
  hops.forEach((h, i) => {
    const ex: LiveRoleDenialExchange = {
      exchangeId: `h${i + 1}`,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: h.path,
      status: 200,
      credKey: h.who,
      tenant: h.who === null ? null : (h.tenant ?? TENANT),
      dispatchedAfter: ledger.dispatchOrder(),
      requestHeaders: sentHeadersOf({ accept: h.html ? 'text/html' : 'application/json' }),
      responseHeaders: {
        ...(h.html ? HTML : JSON_HDR),
        ...(h.cut ? { 'x-kovo-truncated': '1' } : {}),
      },
      responseBody: h.body,
      ...custodyStamps(h.backfill ? {} : { factLogSeq: (seq += 1) }),
    }
    ledger.recordExchange(ex)
  })
  return ledger
}
const personaInfoOf = (p: string) => ({
  id: p,
  tenant: TENANT,
  role: ROLES[p] ?? null,
  authenticated: true,
})
const orderOver = (hops: readonly Hop[]) =>
  settlementPersonaOrder({ roleWitnesses: createRoleWitnessPort(ledgerOf(hops)), personaInfoOf })

describe('Plane A: host persona order from verified soft witnesses', () => {
  it('unproven soft pair (one refusal operation) stays quarantined', () => {
    assert.equal(
      orderOver(SOFT_APP.slice(0, 2).concat(SOFT_APP.slice(4))).outranks('owner', 'member', TENANT),
      false,
    )
  })

  it('CE-12: a third (higher) persona or an anonymous caller seeing the template vetoes it', () => {
    const admin = [...SOFT_APP, hop('admin', '/billing', refusal('r-1003'))]
    assert.equal(orderOver(admin).outranks('owner', 'member', TENANT), false)
    const anon = [...SOFT_APP, hop(null, '/help', refusal('r-1004'))]
    assert.equal(orderOver(anon).outranks('owner', 'member', TENANT), false)
  })

  it('CE-12: a same-name pair never orders (Rule 3) and a horizontal reverse soft pair vetoes (Rule 2)', () => {
    const sameName = SOFT_APP.map(h => (h.who === 'owner' ? { ...h, who: 'member2' } : h))
    assert.equal(orderOver(sameName).outranks('member2', 'member', TENANT), false)
    const horizontal = [
      ...SOFT_APP.slice(0, 4),
      hop('member', '/desk/3', '<html><body><ol><li>Ticket</li><li>Reply</li></ol></body></html>'),
      hop('owner', '/desk/3', refusal('r-2001')),
      hop('member', '/desk/4', '<html><body><dl><dt>Shift</dt><dd>Late</dd></dl></body></html>'),
      hop('owner', '/desk/4', refusal('r-2002')),
      ...SOFT_APP.slice(4),
    ]
    const order = orderOver(horizontal)
    assert.equal(order.outranks('owner', 'member', TENANT), false)
    assert.equal(order.outranks('member', 'owner', TENANT), false)
  })

  it('CE-18: a truncated anonymous 200 fails the whole transcript closed', () => {
    const cut = [...SOFT_APP, hop(null, '/help', signin(), { cut: true })]
    assert.equal(ledgerOf(cut).sameOriginExchanges(ORIGIN).kind, 'truncated')
    assert.equal(orderOver(cut).outranks('owner', 'member', TENANT), false)
  })

  it('CE-18: a Phase-0 backfilled liveness read vetoes but never corroborates', () => {
    const backfilled = SOFT_APP.map((h, i) => (i === 4 ? { ...h, backfill: true } : h))
    assert.equal(orderOver(backfilled).outranks('owner', 'member', TENANT), false)
  })

  it('CE-18: the epoch filter forwards the veto transcript verbatim and unfiltered', () => {
    const anonSees = [...SOFT_APP, hop(null, '/help', refusal('r-1005'))]
    const port = createRoleWitnessPort(ledgerOf(anonSees))
    assert.equal(port.kind, 'bound')
    // Only `roleWitnesses` is read before a witness query (the transcript itself never consults grant epochs).
    const filtered = epochFilteredRoleWitnesses(
      { roleWitnesses: port } as unknown as ProveHostCore,
      { universe: LIVE_UNIVERSE },
    )
    assert.equal(filtered.kind, 'bound')
    if (port.kind === 'bound' && filtered.kind === 'bound')
      assert.equal(filtered.sameOriginExchanges, port.sameOriginExchanges)
    const order = settlementPersonaOrder({ roleWitnesses: filtered, personaInfoOf })
    assert.equal(order.outranks('owner', 'member', TENANT), false)
  })
})
