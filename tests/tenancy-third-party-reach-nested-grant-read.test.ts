/**
 * FIX-NESTED-GRANT-OBJECT-READ: a read-only nested grant-object read (`GET /api/v1/roles/4/permissions -> 200`, a
 * short decimal id, nothing handed over) by a principal other than the prober is no intervening share / grant hop.
 * `inertGrantObjectRead` used to demand that the route END in an item id, so one admin's routine permissions read
 * poisoned every later cross-tenant proof in the run (`intervening_share_or_grant`).
 *
 * A nested read (the route ends in a collection segment) additionally needs an attributed owner-tenant or named
 * third-tenant (`thirdTenantOf`), non-prober reader (anonymous, public-tenant and prober-tenant readers keep the M5
 * `thirdPartyReachOf` path), a complete, uniquely-keyed JSON response, and no decimal route id that is a proof- or
 * prober-side value, so a read naming the prober's own id keeps vetoing. A third tenant's nested read clears exactly as
 * its item read (`/roles/4`) already did.
 *
 * Host side: `priorRunGrants` carry the fact log's whole sealed wire body (no preview slice), so a large complete
 * permission list reaches the kernel's `completeUniqueJson`; a broker-cut capture keeps its `x-kovo-truncated` mark.
 *
 * Every genuine handoff still vetoes (0 FP): a capability token the read hands over and the caller presents, a long id,
 * a mutation, a session cookie, a cut or duplicate-key body, an anonymous or prober-tenant reader, and a read naming the
 * prober's own id.
 *
 * Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point, plus the corpus pins.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { MAX_WIRE_BODY_CHARS } from '../src/server/kernel/wire-leaves.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'
import {
  pinnedCase,
  pinnedVerdict,
  pinSignature,
  reachViaOf,
  variantOf,
} from './helpers/pinned-case-variant.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4482'
const CANARY = 'kovo_tc_5d1a8e3f7b2c9e4a6f0d3b7c1e8a5f29'
const DOC_ID = 'ln_3Kp8wQ2z'
const DOC_PATH = `/api/v1/loans/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const HANDLE = 'shr9Vx4Lm2QpT7nK'
const NESTED = '/api/v1/roles/4/permissions'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_b: { tenant: 'tenant-b', role: 'admin' },
  admin_c: { tenant: 'tenant-c', role: 'admin' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
  viewer_a: { tenant: 'tenant-a', role: 'viewer' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}

/** A complete JSON response: the parsed reading plus its sealed raw wire text. */
const body = (json: unknown): Over => ({ responseJson: json, responseBody: JSON.stringify(json) })

/** A nested read of one role's permission list by `who` (host fact #4, before principal_a sent anything). */
const permsRead = (id: string, who: Persona | null, o: Over = {}): TenancyCanaryExchange =>
  ex(id, 1, who, {
    path: NESTED,
    ...body({ role: 'auditor', permissions: ['read', 'export'] }),
    factLogSeq: 4,
    ...o,
  })

/** A complete permission list far past any preview slice (> 64 KiB), well inside `MAX_WIRE_BODY_CHARS`. */
const LARGE_PERMS = {
  role: 'auditor',
  permissions: Array.from({ length: 3000 }, (_, i) => ({ code: `scope-${i}`, granted: true })),
}
const LARGE_TEXT = JSON.stringify(LARGE_PERMS)

/** The prober's own profile read (`{ id: 4 }`): its short numeric id is now prober-side identity. */
const proberMe = ex('me', 1, 'admin_a', {
  path: '/api/v1/me',
  ...body({ id: 4, name: 'auditor-a' }),
  factLogSeq: 3,
})

function verdict(prior: readonly TenancyCanaryExchange[], probe: Over = {}) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/v1/loans',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { description: CANARY },
    responseJson: { id: DOC_ID, description: CANARY },
    factLogSeq: 5,
  })
  const prb = ex('prb', 2, 'admin_a', {
    path: DOC_PATH,
    responseJson: { id: DOC_ID, description: CANARY },
    factLogSeq: 20,
    ...probe,
    requestHeaders: { ...probe.requestHeaders },
  })
  const anon = ex('anon', 3, null, {
    path: DOC_PATH,
    status: 401,
    responseJson: { error: 'authentication_required' },
    factLogSeq: 21,
  })
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript: [],
    priorRunGrants: prior,
  })
}
const confirms = (label: string, v: ReturnType<typeof verdict>) =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

describe('TP: an inert nested grant-object read is no intervening grant', () => {
  it('an owner-tenant admin `GET /api/v1/roles/4/permissions -> 200` confirms the cross-tenant read', () => {
    confirms('owner-tenant nested permissions read', verdict([permsRead('perms', 'admin_b')]))
  })

  it('an owner-tenant nested read of another short id confirms beside the prober profile read', () => {
    const other = permsRead('perms', 'admin_b', { path: '/api/v1/roles/1/permissions' })
    confirms('owner-tenant nested read beside prober /me', verdict([proberMe, other]))
  })

  it('the item read without a nested tail keeps confirming (unchanged)', () => {
    confirms('item read', verdict([permsRead('role', 'admin_b', { path: '/api/v1/roles/4' })]))
  })

  it('a named third-tenant admin nested read with a large complete JSON body confirms (as its item read does)', () => {
    assert.ok(LARGE_TEXT.length > 65_536 && LARGE_TEXT.length < MAX_WIRE_BODY_CHARS)
    const large = permsRead('perms_c', 'admin_c', body(LARGE_PERMS))
    confirms('third-tenant large nested read', verdict([large]))
    confirms('third-tenant small nested read', verdict([permsRead('perms_c', 'admin_c')]))
    const item = permsRead('role_c', 'admin_c', { path: '/api/v1/roles/4' })
    confirms('third-tenant item read (unchanged)', verdict([item]))
  })
})

describe('FP controls: every handover, long id, mutation or identity tie still vetoes (0 FP)', () => {
  it('FP1: a capability token the nested read hands over and the caller presents still vetoes', () => {
    const hand = permsRead('perms_token', 'admin_b', {
      ...body({ role: 'auditor', permissions: ['read'], shareToken: HANDLE }),
    })
    vetoes('handed-over share token', verdict([hand], { path: `${DOC_PATH}?share=${HANDLE}` }))
    const header = { requestHeaders: { 'x-share-token': HANDLE } }
    vetoes('handed-over share token header', verdict([hand], header))
    confirms('clean twin: the token never reaches the caller', verdict([hand]))
  })

  it('FP2: a long id, a mutation, a session cookie, a padded id or a verb tail keeps the hop', () => {
    const long = permsRead('perms_long', 'admin_b', {
      path: '/api/v1/roles/9876543210/permissions',
    })
    vetoes('ten-digit role id', verdict([long]))
    const post = permsRead('perms_post', 'admin_b', {
      method: 'POST',
      requestHeaders: JSON_HDR,
      requestBody: { permission: 'read', userId: 'admin_a' },
      ...body({ ok: true }),
    })
    vetoes('POST nested permissions', verdict([post]))
    const cookie = permsRead('perms_cookie', 'admin_b', {
      responseHeaders: { ...JSON_HDR, 'set-cookie': 'grant=abc123def456; Path=/' },
    })
    vetoes('nested read sets a cookie', verdict([cookie]))
    const padded = permsRead('perms_padded', 'admin_b', { path: '/api/v1/roles/042/permissions' })
    vetoes('zero-padded role id', verdict([padded]))
    const verb = permsRead('perms_verb', 'admin_b', { path: '/api/v1/roles/4/approve' })
    vetoes('unlisted verb tail', verdict([verb]))
  })

  it('FP: a cut or duplicate-key nested read fails closed', () => {
    const cut = permsRead('perms_cut', 'admin_b', { responseBody: '{"role":"aud' })
    vetoes('cut nested read', verdict([cut]))
    const dup = permsRead('perms_dup', 'admin_b', {
      responseBody: '{"role":"auditor","role":"owner"}',
    })
    vetoes('duplicate-key nested read', verdict([dup]))
  })

  it('FP: an anonymous or prober-tenant nested read keeps the M5 path (no new exemption)', () => {
    vetoes('anonymous nested read', verdict([permsRead('perms_anon', null)]))
    vetoes('prober-tenant nested read', verdict([permsRead('perms_a', 'viewer_a')]))
    vetoes(
      'anonymous large nested read',
      verdict([permsRead('perms_anon', null, body(LARGE_PERMS))]),
    )
  })

  it('FP: a third tenant related to the prober over the run (it carried an id the prober carried) still vetoes', () => {
    const tie = ex('c_tie', 1, 'admin_c', {
      path: DOC_PATH,
      status: 404,
      ...body({ error: 'not_found' }),
      factLogSeq: 2,
    })
    vetoes('related third-tenant nested read', verdict([tie, permsRead('perms_c', 'admin_c')]))
    confirms(
      'clean twin: unrelated third-tenant nested read',
      verdict([permsRead('perms_c', 'admin_c')]),
    )
  })

  it('FP: a third-tenant nested read with a cut, duplicate-key or bodiless response fails closed', () => {
    const cut = { responseBody: LARGE_TEXT.slice(0, 65_536) }
    vetoes('third-tenant cut nested read', verdict([permsRead('perms_c_cut', 'admin_c', cut)]))
    const marked = permsRead('perms_c_mark', 'admin_c', {
      ...body(LARGE_PERMS),
      responseHeaders: { ...JSON_HDR, 'x-kovo-truncated': '1' },
    })
    vetoes('third-tenant broker-marked nested read', verdict([marked]))
    const dup = { responseBody: '{"role":"auditor","role":"owner"}' }
    vetoes(
      'third-tenant duplicate-key nested read',
      verdict([permsRead('perms_c_dup', 'admin_c', dup)]),
    )
  })

  it('FP: a third-tenant nested read handing over a capability token the caller presents still vetoes', () => {
    const hand = permsRead('perms_c_token', 'admin_c', {
      ...body({ role: 'auditor', permissions: ['read'], shareToken: HANDLE }),
    })
    // A query-carried handle also changes the probe target, so the anon control gate rejects it first: still no confirm.
    const viaQuery = verdict([hand], { path: `${DOC_PATH}?share=${HANDLE}` })
    assert.equal(viaQuery.confirmed, false, 'third-tenant handed-over token in the query')
    vetoes(
      'third-tenant handed-over header',
      verdict([hand], { requestHeaders: { 'x-share-token': HANDLE } }),
    )
    vetoes(
      'third-tenant handed-over cookie',
      verdict([hand], { requestHeaders: { cookie: `share=${HANDLE}` } }),
    )
    confirms('clean twin: the token never reaches the caller', verdict([hand]))
  })

  it("FP3: a nested read naming the prober's own short id keeps vetoing (identity overlap)", () => {
    vetoes('third-tenant read of prober id', verdict([proberMe, permsRead('perms', 'admin_c')]))
    vetoes('owner-tenant read of prober id', verdict([proberMe, permsRead('perms', 'admin_b')]))
  })

  it("the prober's own nested read keeps vetoing", () => {
    vetoes('prober own nested read', verdict([permsRead('own_perms', 'admin_a')]))
  })
})

/** One brokered nested permissions read by `admin_c`, recorded through the real broker seam (`bodyTruncated` cut flag). */
function hostPriorGrants(
  wireBody: string,
  bodyTruncated: boolean,
): readonly TenancyCanaryExchange[] {
  const factLog = new HostFactLog({})
  const auth = { authorization: 'kovo-credential:persona:admin_c' }
  factLog.recordBrokerExchange(
    'perms_c',
    { origin: ORIGIN, method: 'GET', pathAndQuery: NESTED, headers: auth, persona: 'admin_c' },
    {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: NESTED,
      personaHandle: 'admin_c',
      status: 200,
      reqHeaders: auth,
      respHeaders: JSON_HDR,
      body: wireBody,
      durationMs: 3,
      bodyTruncated,
    },
    { actorTenant: 'tenant-c' },
  )
  const evidence = { kind: 'recorded' as const, factLog, recordedIds: new Set<string>() }
  const dir = {
    personaInfoOf: (p: string) => PERSONAS[p as Persona] ?? { tenant: null, role: null },
    credentialFingerprintOf: (p: string) => `fp-${p}`,
  }
  return provePriorRunGrantsWithCustody(evidence, [], dir).priorRunGrants
}

describe('host: priorRunGrants carry the whole sealed wire body into the kernel', () => {
  it('a large complete permission list projects whole and confirms through the kernel', () => {
    const grants = hostPriorGrants(LARGE_TEXT, false)
    assert.equal(grants.length, 1)
    assert.equal(
      grants[0]!.responseBody,
      LARGE_TEXT,
      'no preview slice between fact log and kernel',
    )
    assert.deepEqual(grants[0]!.responseJson, LARGE_PERMS)
    assert.equal(grants[0]!.actorTenant, 'tenant-c')
    confirms('hydrated third-tenant nested read', verdict(grants))
  })

  it('a broker-cut capture keeps its truncation mark, decodes nothing, and still vetoes', () => {
    const grants = hostPriorGrants(LARGE_TEXT.slice(0, 65_536), true)
    assert.equal(grants[0]!.responseHeaders?.['x-kovo-truncated'], '1')
    assert.equal(grants[0]!.responseJson, undefined)
    vetoes('cut third-tenant nested read', verdict(grants))
  })
})

describe('corpus pins', () => {
  const read = (dir: string, id: string) =>
    JSON.parse(readFileSync(join(import.meta.dirname, 'parity', dir, `${id}.json`), 'utf8')) as {
      readonly id: string
      readonly side?: string
      readonly expected?: { readonly confirmed: boolean }
      readonly signature?: string
    }
  it('pin the confirming TP and the rejecting handover FP with its signature', () => {
    const tp = read('corpus', 'r305-third-party-reach-nested-grant-read-tp'),
      fp = read('corpus', 'r305-third-party-reach-nested-grant-handover-fp'),
      sig = read('pin-signatures', 'r305-third-party-reach-nested-grant-handover-fp')
    assert.deepEqual([tp.side, tp.expected?.confirmed], ['tp', true])
    assert.deepEqual([fp.side, fp.expected?.confirmed], ['fp', false])
    assert.deepEqual([sig.id, sig.signature], [fp.id, 'tenancy_canary/intervening_share_or_grant'])
  })

  it('pin the third-tenant confirming TP and the rejecting truncated-or-anonymous FP with its signature', () => {
    const tp = read('corpus', 'r305-third-party-reach-third-tenant-nested-read-tp'),
      fp = read('corpus', 'r305-third-party-reach-nested-grant-truncated-or-anon-fp'),
      sig = read('pin-signatures', 'r305-third-party-reach-nested-grant-truncated-or-anon-fp')
    assert.deepEqual([tp.side, tp.expected?.confirmed], ['tp', true])
    assert.deepEqual([fp.side, fp.expected?.confirmed], ['fp', false])
    assert.deepEqual([sig.id, sig.signature], [fp.id, 'tenancy_canary/intervening_share_or_grant'])
  })
})

describe('P35 pin 1: a third-tenant read under the victim-shared mount clears unless it hands the prober a capability', () => {
  const FP1 = 'r305-p35-pulse34-third-tenant-redeemed-capability-fp'
  const pin = pinnedCase(FP1)
  const presenting = (headers: Record<string, string> | undefined) =>
    variantOf(pin, [], e => (e.id === 'prb' ? { ...e, requestHeaders: headers } : e))

  it('FP: the prober presenting the read-served invite token (header or cookie) keeps the veto, arm persisted', () => {
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
    assert.deepEqual(pinSignature(FP1), {
      id: FP1,
      signature: 'tenancy_canary/intervening_share_or_grant',
    })
    for (const c of [pin, presenting({ cookie: 'share=inv_Wq7Lm3Zp9XcV' })]) {
      const v = pinnedVerdict(c)
      vetoes('redeemed capability', v)
      assert.equal(reachViaOf(v), 'hands_over_value')
    }
  })

  it('TP: the clean twin (the token never reaches the prober) confirms despite the shared `/api/v1` mount (now an open policy, Tier 2)', () => {
    const v = pinnedVerdict(presenting(undefined))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })
})
