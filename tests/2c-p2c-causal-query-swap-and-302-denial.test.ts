/**
 * @kernel
 * P2-2C P-2c: the KFIX-C exact-slot query swap and KFIX-B strict denial redirect legs of the `tenancy_canary` causal
 * effect (`src/server/kernel/causal/adapters/query-swap-denial-redirect.ts`), wired onto `mode.kind === 'read'` ONLY,
 * on ONE real sealed fact projection. principal_a's search read `?q=id <pk>` serving principal_b's host-minted seed
 * confirms when principal_a's swap of ONLY the key token for a fresh host mint (`?q=id <fresh>`) answered empty, a wire
 * `403` / `404`, or a strict out-of-scope `302` bounce (cookie-free before the probe, or with a flash cookie after it
 * beside live session continuity). Every 0.0% FP clean twin rejects: a model-picked operand, a mismatched slot, a swap
 * that still serves the seed (an ignored parameter), a login-wall bounce, a swap on a conflicting credential, a
 * resource-scoped `302`, a session-rotating cookie, and a write's PRG `302` (read or write mode). Synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { TenancyReadAddress } from '../src/server/kernel/causal/adapters/query-swap-denial-redirect.ts'
import { CAUSAL_EFFECT_REGISTRY } from '../src/server/kernel/causal/effects/generated-effects-index.ts'
import {
  evaluateTenancyCanaryEffect,
  type TenancyCanaryEffect,
  type TenancyCanaryMint,
  type TenancyCanaryResult,
} from '../src/server/kernel/causal/effects/tenancy-canary-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { UNATTESTED_TENANT_HIERARCHY } from '../src/server/kernel/support/tenant-boundary-relation.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app-a.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const SEED = 'kovo_tc_4b7e0c93d15fa2687e3b9c0d1a5f2e84'
const FRESH = 'kovo_tc_9d2c51e0a7b34f86c1e05d9a3b7f2c64'
const MUT = 'kovo_tc_1e6a3f90c2b84d57a0e19c3d5b7f4a28'
const KEY = 'it-7f3k'
const SEARCH = '/api/items/search'
const READ = `/api/items/${KEY}`
const at = (v: string, extra = '&limit=5'): string => `${SEARCH}?q=id%20${v}${extra}`

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>
interface Who {
  readonly persona: string
  readonly tenant: string
  readonly role: string
}
const OWNER: Who = { persona: 'owner-b', tenant: 'tenant-b', role: 'member' }
const PROBER: Who = { persona: 'prober-a', tenant: 'tenant-a', role: 'member' }
const OTHER: Who = { persona: 'prober-c', tenant: 'tenant-c', role: 'member' }

interface Hop {
  readonly who: Who | null
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly res?: unknown
  readonly req?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly cookie?: string
}
function hop(h: Hop): Raw {
  const who = h.who
  return {
    method: h.method ?? 'GET',
    pathAndQuery: h.path,
    requestHeaders: {
      accept: 'application/json',
      ...(who === null ? {} : { cookie: h.cookie ?? `sid=${who.persona}` }),
      ...(h.req === undefined ? {} : JSON_HDR),
    },
    ...(h.req === undefined ? {} : { requestBody: JSON.stringify(h.req) }),
    ...(who === null ? {} : { actorPersona: who.persona, tenant: who.tenant, role: who.role }),
    status: h.status,
    responseHeaders: { ...JSON_HDR, ...h.headers },
    responseBody: h.res === undefined ? '' : JSON.stringify(h.res),
  }
}

const EMPTY = { items: [] }
const HIT = { items: [{ id: KEY, title: SEED }] }
const OWNER_READ = hop({ who: OWNER, path: READ, status: 200, res: { id: KEY, title: SEED } })
const DENIED_403 = hop({ who: PROBER, path: READ, status: 403, res: { error: 'forbidden' } })
const ANON_401 = hop({ who: null, path: at(KEY), status: 401, res: { error: 'unauthorized' } })
const swapHop = (o: Partial<Hop> = {}): Raw =>
  hop({ who: PROBER, path: at(FRESH), status: 200, res: EMPTY, ...o })
/** A `302` with `location` (and `extra` headers) overlaid on a raw exchange. */
const redirect = (location: string, extra: Record<string, string> = {}): Partial<Raw> => ({
  status: 302,
  responseHeaders: { ...JSON_HDR, location, ...extra },
  responseBody: '',
})
const bounce = (location: string, headers: Record<string, string> = {}): Partial<Hop> => ({
  status: 302,
  res: undefined,
  headers: { location, ...headers },
})

interface Fixture {
  /** The swap exchange (`null`: a `direct` read address, no swap leg). */
  readonly swap?: Raw | null
  /** The swap lies after the probe (then `live` is its own served read after it). */
  readonly swapAfterProbe?: boolean
  readonly live?: Raw
  readonly anon?: Raw
  readonly operand?: TenancyCanaryMint
  readonly slot?: string
  readonly probe?: Raw
  /** principal_a's refused canonical read (default: a wire `403`). */
  readonly denied?: Raw
  /** Window exchanges between the anchor and the probe. */
  readonly between?: readonly Raw[]
}

const mint = (
  canary: string,
  who: Who,
  purpose: TenancyCanaryMint['purpose'],
): TenancyCanaryMint => ({
  canary,
  ownerPersona: who.persona,
  ownerTenant: who.tenant,
  purpose,
  draw: null,
})

/** Seals the read round in host order (`sent = 2k`, `done = 2k + 1`) and judges the effect for the probe. */
function round(f: Fixture = {}): {
  readonly result: TenancyCanaryResult
  readonly e: TenancyCanaryEffect
} {
  const swapRaw = f.swap === undefined ? swapHop() : f.swap
  const after = f.swapAfterProbe === true
  const anchorRes = { id: KEY, title: SEED }
  const raws: { readonly raw: Raw; readonly tag: string }[] = [
    {
      raw: hop({
        who: OWNER,
        method: 'POST',
        path: '/api/items',
        status: 201,
        res: anchorRes,
        req: { title: SEED },
      }),
      tag: 'anchor',
    },
    ...(swapRaw === null ? [] : [{ raw: OWNER_READ, tag: 'owner' }]),
    ...(swapRaw === null ? [] : [{ raw: f.denied ?? DENIED_403, tag: 'denied' }]),
    ...(f.between ?? []).map(raw => ({ raw, tag: 'window' })),
    ...(swapRaw !== null && !after ? [{ raw: swapRaw, tag: 'swap' }] : []),
    { raw: f.probe ?? hop({ who: PROBER, path: at(KEY), status: 200, res: HIT }), tag: 'probe' },
    ...(swapRaw !== null && after ? [{ raw: swapRaw, tag: 'swap' }] : []),
    ...(f.live === undefined ? [] : [{ raw: f.live, tag: 'live' }]),
    { raw: f.anon ?? ANON_401, tag: 'anon' },
  ]
  const exchanges = raws.map(({ raw, tag }, i) => ({
    origin: ORIGIN,
    ...raw,
    exchangeId: `${tag}-${i + 1}`,
    seq: i + 1,
    sentOrder: 2 * i + 2,
    doneOrder: 2 * i + 3,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const armsOf = (tag: string): CustodyArm[] =>
    facts.flatMap(fact => {
      if (!fact.exchangeId.startsWith(`${tag}-`)) return []
      const arm = p.arm(fact)
      assert.ok(arm, fact.exchangeId)
      return [arm]
    })
  const one = (tag: string): CustodyArm => armsOf(tag)[0]!
  const address: TenancyReadAddress =
    swapRaw === null
      ? { kind: 'direct' }
      : {
          kind: 'query_swap',
          slot: f.slot ?? 'q',
          key: KEY,
          operand: f.operand ?? mint(FRESH, PROBER, 'attacker_mutation'),
          swap: one('swap'),
          ownerRead: one('owner'),
          denied: one('denied'),
          live: f.live === undefined ? one('probe') : one('live'),
        }
  const e: TenancyCanaryEffect = {
    mode: { kind: 'read', address },
    seed: mint(SEED, OWNER, 'victim_seed'),
    anchor: one('anchor'),
    probe: one('probe'),
    anonControl: one('anon'),
    window: [
      ...armsOf('owner'),
      ...armsOf('denied'),
      ...armsOf('window'),
      ...(after ? [] : armsOf('swap')),
    ],
    priorRunGrants: [],
    peerClaim: { sameTenantPeer: 'not_claimed' },
    tenantHierarchy: UNATTESTED_TENANT_HIERARCHY,
  }
  const result = evaluateTenancyCanaryEffect(p, one('probe'), e)
  const viaRegistry = CAUSAL_EFFECT_REGISTRY.tenancy_canary.evaluate(
    { projection: p, probe: one('probe') },
    e,
  )
  assert.deepEqual(viaRegistry, result)
  return { result, e }
}

const CONFIRMED = { ok: true, entropyBits: 128 }
function rejects(r: TenancyCanaryResult, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  if (r.ok) return
  const u = r.unsat as { readonly code?: string; readonly reason?: string }
  assert.equal(u.code ?? u.reason, reason, JSON.stringify(r.unsat))
}
const PERSONA_LIVE = hop({
  who: PROBER,
  path: '/api/me',
  status: 200,
  res: { id: 'u-prober', name: 'prober' },
})

describe('KFIX-C query swap: true positives', () => {
  test('owner pk in the query slot + host-minted swap answered empty confirms on read disclosure', () => {
    assert.deepEqual(round().result, CONFIRMED)
  })

  test('a 403 or a non-gone 404 swap refusal confirms', () => {
    assert.deepEqual(
      round({ swap: swapHop({ status: 403, res: { error: 'forbidden' } }) }).result,
      CONFIRMED,
    )
    assert.deepEqual(
      round({ swap: swapHop({ status: 404, res: { error: 'not_found' } }) }).result,
      CONFIRMED,
    )
  })

  test('under a held swap leg an anonymous search served empty (no seed, no key) confirms', () => {
    const anon = hop({ who: null, path: at(KEY), status: 200, res: EMPTY })
    assert.deepEqual(round({ anon }).result, CONFIRMED)
  })
})

describe('KFIX-C query swap: rejecting FP clean twins', () => {
  test('a non-host-minted or foreign-owned swap operand rejects', () => {
    const modelPicked = mint('it-0000', PROBER, 'attacker_mutation')
    const swap = swapHop({ path: at('it-0000') })
    rejects(round({ swap, operand: modelPicked }).result, 'swap_operand_not_host_minted')
    rejects(
      round({ operand: mint(FRESH, OWNER, 'attacker_mutation') }).result,
      'swap_operand_not_host_minted',
    )
    rejects(
      round({ operand: mint(FRESH, PROBER, 'victim_seed') }).result,
      'swap_operand_not_host_minted',
    )
  })

  test('a mismatched query slot rejects (other slot, extra entry, changed sibling, other path)', () => {
    rejects(round({ slot: 'filter' }).result, 'swap_key_unbound')
    const other = `${SEARCH}?q=id%20${KEY}&limit=5&owner=${FRESH}`
    rejects(round({ swap: swapHop({ path: other }) }).result, 'swap_slot_mismatch')
    rejects(round({ swap: swapHop({ path: at(FRESH, '&limit=50') }) }).result, 'swap_slot_mismatch')
    rejects(
      round({ swap: swapHop({ path: `/api/items/find?q=id%20${FRESH}&limit=5` }) }).result,
      'swap_slot_mismatch',
    )
  })

  test('a shared directory with no refused canonical read (positive non-entitlement) rejects', () => {
    const shared = hop({ who: PROBER, path: READ, status: 200, res: { id: KEY, title: SEED } })
    rejects(round({ denied: shared }).result, 'denied_read_not_refused')
    const sub = hop({
      who: PROBER,
      path: `${READ}/settings`,
      status: 403,
      res: { error: 'forbidden' },
    })
    rejects(round({ denied: sub }).result, 'denied_read_unbound')
    const other = hop({ who: OTHER, path: READ, status: 403, res: { error: 'forbidden' } })
    rejects(round({ denied: other }).result, 'denied_unbound')
  })

  test('a method-drifted swap or denied read rejects through the binding layer', () => {
    const headSwap = round({ swap: swapHop({ method: 'HEAD', res: undefined }) }).result
    assert.equal(headSwap.ok, false, JSON.stringify(headSwap))
    const headDenied = round({ denied: { ...DENIED_403, method: 'HEAD', responseBody: '' } }).result
    assert.equal(headDenied.ok, false, JSON.stringify(headDenied))
  })

  test('a swap that still serves the seed or the key (ignored parameter) rejects', () => {
    rejects(round({ swap: swapHop({ res: HIT }) }).result, 'swap_not_refused')
    rejects(round({ swap: swapHop({ res: { items: [{ id: KEY }] } }) }).result, 'swap_not_refused')
  })

  test('a reused operand, an anonymous search showing the key, or a direct address with a served anon rejects', () => {
    const echo = hop({
      who: PROBER,
      path: `/api/notes?tag=${FRESH}`,
      status: 200,
      res: { notes: [{ id: 'n-1' }] },
    })
    rejects(round({ between: [echo] }).result, 'swap_operand_reused')
    const anonKey = hop({ who: null, path: at(KEY), status: 200, res: { items: [{ id: KEY }] } })
    rejects(round({ anon: anonKey }).result, 'anon_not_denied')
    const anonEmpty = hop({ who: null, path: at(KEY), status: 200, res: EMPTY })
    rejects(round({ swap: null, anon: anonEmpty }).result, 'anon_not_denied')
  })
})

describe('KFIX-B strict 302 denial redirect (read probes only): true positives', () => {
  test('a key-slot-dropping bounce of the canonical read refuses it (beside 403 / 404)', () => {
    for (const location of ['/api/items/', '/', '/api/items'])
      assert.deepEqual(
        round({ denied: { ...DENIED_403, ...redirect(location) } }).result,
        CONFIRMED,
      )
    const gone = hop({ who: PROBER, path: READ, status: 404, res: { error: 'not_found' } })
    assert.deepEqual(round({ denied: gone }).result, CONFIRMED)
  })

  test('a cookie-free query-drop bounce before the probe confirms', () => {
    assert.deepEqual(round({ swap: swapHop(bounce(SEARCH)) }).result, CONFIRMED)
    assert.deepEqual(round({ swap: swapHop(bounce('/api/items/')) }).result, CONFIRMED)
  })

  test('a bounce setting a non-session flash cookie after the probe, with live session continuity, confirms', () => {
    const flash = bounce(SEARCH, { 'set-cookie': 'flash=not_permitted; Path=/; HttpOnly' })
    assert.deepEqual(
      round({ swap: swapHop(flash), swapAfterProbe: true, live: PERSONA_LIVE }).result,
      CONFIRMED,
    )
  })
})

describe('KFIX-B strict 302 denial redirect: rejecting FP clean twins', () => {
  test('a login-wall bounce (dead session) or a 401 never refuses an authenticated swap', () => {
    rejects(
      round({ swap: swapHop(bounce('/login?next=%2Fapi%2Fitems%2Fsearch')) }).result,
      'swap_not_refused',
    )
    rejects(round({ swap: swapHop(bounce('/login')) }).result, 'swap_not_refused')
    rejects(
      round({ swap: swapHop({ status: 401, res: { error: 'unauthorized' } }) }).result,
      'swap_not_refused',
    )
  })

  test('a swap on a conflicting credential rejects', () => {
    rejects(round({ swap: swapHop({ cookie: 'sid=prober-a-2' }) }).result, 'swap_unbound')
    rejects(
      round({ swap: hop({ who: OTHER, path: at(FRESH), status: 200, res: EMPTY }) }).result,
      'swap_unbound',
    )
  })

  test('a login-wall, resource-scoped or cookie-setting-before-probe denied read never refuses', () => {
    const deny = (location: string, extra: Record<string, string> = {}): Raw => ({
      ...DENIED_403,
      ...redirect(location, extra),
    })
    rejects(round({ denied: deny('/login') }).result, 'denied_read_not_refused')
    for (const location of [`${READ}/`, `${READ}/view`, `/api/items/?id=${KEY}`, '/api/items/#x'])
      rejects(round({ denied: deny(location) }).result, 'denied_read_not_refused')
    rejects(
      round({ denied: deny('/api/items/', { 'set-cookie': 'flash=x' }) }).result,
      'denied_cookie_before_probe',
    )
  })

  test('a resource-scoped or ambiguous 302 (deeper, re-queried, operand-showing, cross-origin) rejects', () => {
    for (const location of [
      `/api/items/search/${FRESH}`,
      `${SEARCH}?view=all`,
      `${SEARCH}#q`,
      'https://sso.example.test/api/items',
    ])
      rejects(round({ swap: swapHop(bounce(location)) }).result, 'swap_not_refused')
    const refresh = bounce(SEARCH, { refresh: '0; url=/api/items/search' })
    rejects(round({ swap: swapHop(refresh) }).result, 'swap_not_refused')
  })

  test('a cookie-setting bounce before the probe, or a session-rotating one, rejects', () => {
    const flash = bounce(SEARCH, { 'set-cookie': 'flash=not_permitted; Path=/' })
    rejects(round({ swap: swapHop(flash) }).result, 'swap_cookie_before_probe')
    const rotated = hop({
      who: PROBER,
      path: '/api/me',
      status: 200,
      res: { id: 'u' },
      cookie: 'sid=rotated-9',
    })
    const rotate = bounce(SEARCH, { 'set-cookie': 'sid=rotated-9; Path=/' })
    rejects(
      round({ swap: swapHop(rotate), swapAfterProbe: true, live: rotated }).result,
      'live_unbound',
    )
    const dropped = hop({
      who: PROBER,
      path: '/api/me',
      status: 401,
      res: { error: 'unauthorized' },
    })
    rejects(
      round({ swap: swapHop(flash), swapAfterProbe: true, live: dropped }).result,
      'swap_live_unserved',
    )
  })

  test("a write's PRG 302 never reads as a refusal (read mode window, write mode untouched)", () => {
    const prg = hop({
      who: PROBER,
      method: 'POST',
      path: '/api/items',
      status: 302,
      req: { title: 'x' },
      headers: { location: '/api/items/' },
    })
    rejects(round({ between: [prg] }).result, 'grant_window_intruded')
    rejects(
      round({
        swap: hop({
          who: PROBER,
          method: 'POST',
          path: at(FRESH),
          status: 302,
          req: {},
          headers: { location: SEARCH },
        }),
      }).result,
      'swap_slot_mismatch',
    )
  })
})
