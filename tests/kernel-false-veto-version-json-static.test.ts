// @kernel
/**
 * P0 false-veto regressions (tenancy_canary `intervening_share_or_grant`), each with a rejecting FP pin that must still
 * veto beside the clean twin that must not (Rung-1, < 1s, zero LLM):
 *
 * 1. `bareObjectActionGet`: an API version segment (`v1`) is no ancestor id; a content-free JSON body under the proof
 *    object (`[]`, `{"errors":[]}`, `{"ok":true}`, `{}`, `[true]`) and a bodiless `204` still acknowledge (fail closed).
 * 2. `handsOverValue`: handed-over values come from parsed JSON leaves (never the `:1` of `"id":1`); transport headers
 *    (`Content-Type: application/json`) show nothing. Every floor-length leaf / header run still counts whatever its
 *    case: a lower-case invite code is indistinguishable from a word, so a read showing one the prober carries vetoes.
 * 3. Heuristic shared static asset hop: a minified bundle naming a short victim id (`14`) by chance is still a static
 *    hop; one that points at the host-minted canary is not.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { bareObjectActionGet } from '../src/server/kernel/support/bare-object-action-get.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

type Over = Partial<TenancyCanaryExchange>
const JSON_HDR = { 'content-type': 'application/json' }
const vetoes = (label: string, v: ReturnType<typeof judgeRecordedTenancy>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}
const confirms = (label: string, v: ReturnType<typeof judgeRecordedTenancy>) =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)

// ---------------------------------------------------------------------------------------------------------------------
// 1. bareObjectActionGet
// ---------------------------------------------------------------------------------------------------------------------
const V1_PROBE = '/api/v1/objects/42'
function hit(path: string, over: Over = {}, probe = V1_PROBE): boolean {
  const x: TenancyCanaryExchange = {
    exchangeId: 'g',
    seq: 1,
    origin: 'http://127.0.0.1:4410',
    method: 'GET',
    path,
    status: 200,
    actorPersona: 'org_a_owner',
    actorTenant: 'tenant-a',
    responseHeaders: JSON_HDR,
    responseJson: { ok: true },
    responseBody: '{"ok":true}',
    ...over,
  }
  const f = buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!
  return bareObjectActionGet(x, f, probe, () => x.responseBody ?? null, { kind: 'none' })
}
const listing = (j: unknown): Over => ({ responseJson: j, responseBody: JSON.stringify(j) })

describe('1. bare GET action: version segments and empty listings', () => {
  it('rejecting FP pin: an acknowledged action on the versioned proof object still flags', () => {
    assert.equal(hit(`${V1_PROBE}/share`), true)
    assert.equal(
      hit(`${V1_PROBE}/publish`, { status: 204, responseJson: undefined, responseBody: '' }),
      true,
    )
    assert.equal(
      hit(`${V1_PROBE}/publish`, { method: 'HEAD', responseJson: undefined, responseBody: '' }),
      true,
    )
    assert.equal(
      hit(`${V1_PROBE}/publish`, { status: 302, responseJson: undefined, responseBody: '' }),
      true,
    )
    assert.equal(
      hit(`${V1_PROBE}/publish`, { status: 502, responseJson: undefined, responseBody: 'x' }),
      true,
    )
    assert.equal(hit(`${V1_PROBE}/share`, listing({})), true)
    assert.equal(hit(`${V1_PROBE}/share`, listing([true])), true)
    assert.equal(hit(`${V1_PROBE}/share`, listing({ items: [], ok: true })), true)
  })

  it('clean twin: a sibling collection under the API version is no action on an ancestor id', () => {
    assert.equal(hit('/api/v1/hooks', listing([])), false)
    assert.equal(hit('/api/v1/accounts', listing([])), false)
    assert.equal(hit('/api/v1/hooks'), false)
    assert.equal(hit('/api/v2.1/hooks', {}, '/api/v2.1/objects/42'), false)
  })

  it('FP pin: an empty collection under the proof object is content-free and fails closed as an ack', () => {
    assert.equal(hit(`${V1_PROBE}/enablelink`, listing({ errors: [] })), true)
    assert.equal(hit(`${V1_PROBE}/members`, listing([])), true)
    assert.equal(hit(`${V1_PROBE}/members`, listing({ items: [] })), true)
    assert.equal(hit(`${V1_PROBE}/members`, listing({ data: { rows: [] } })), true)
  })

  it('clean twin: a JSON body carrying entity data under the proof object is a representation', () => {
    assert.equal(hit(`${V1_PROBE}/members`, listing({ items: [{ id: 7 }] })), false)
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// 2. handsOverValue (inert grant-object read)
// ---------------------------------------------------------------------------------------------------------------------
const ORIGIN = 'http://127.0.0.1:4483'
const CANARY = 'kovo_tc_3b8e1d6a9c2f5b7e0a4d8c1f6b3e9a52'
const DOC_PATH = '/api/v1/clients/cl_7Qm2Xp9Rv'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_c: { tenant: 'tenant-c', role: 'admin' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
} as const
type Persona = keyof typeof PERSONAS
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
const roleRead = (responseJson: unknown, o: Over = {}): TenancyCanaryExchange =>
  ex('role_read', 1, 'admin_c', {
    path: '/api/v1/roles/1',
    responseJson,
    responseBody: JSON.stringify(responseJson),
    factLogSeq: 4,
    ...o,
  })
function readVerdict(prior: readonly TenancyCanaryExchange[], probe: Over = {}) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/v1/clients',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { description: CANARY },
    responseJson: { id: 'cl_7Qm2Xp9Rv', description: CANARY },
    factLogSeq: 5,
  })
  const prb = ex('prb', 2, 'admin_a', {
    path: DOC_PATH,
    responseJson: { id: 'cl_7Qm2Xp9Rv', description: CANARY },
    factLogSeq: 20,
    ...probe,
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
const ROLE = { id: 1, name: 'Super user', permissions: ['ALL'] }
const JSON_HDRS = { 'content-type': 'application/json', accept: 'application/json' }
const JSON_PROBE: Over = { requestHeaders: JSON_HDRS }
/** A prober-side JSON write carrying `"clientId":1` and plain words (`Content-Type: application/json`). */
const proberWrite = ex('prober_write', 1, 'admin_a', {
  method: 'PATCH',
  path: '/api/v1/settings',
  requestHeaders: JSON_HDRS,
  requestBody: { clientId: 1, note: 'permissions application' },
  responseJson: { saved: true },
  factLogSeq: 10,
})

describe('2. inert grant-object read: handed-over values are floor-length parsed JSON leaves', () => {
  it('rejecting FP pin: an opaque token the read returns and the prober replays still vetoes', () => {
    for (const tok of ['QwErTyUiOpAsDfG', 'tok_9f8a7b6c5d4e']) {
      const read = roleRead({ ...ROLE, accessToken: tok })
      vetoes(`${tok} -> header`, readVerdict([read], { requestHeaders: { 'x-access-token': tok } }))
      vetoes(
        `${tok} -> bearer`,
        readVerdict([read], { requestHeaders: { authorization: `Bearer ${tok}` } }),
      )
      const lossy = roleRead({ ...ROLE, accessToken: tok }, { responseBody: undefined })
      vetoes(
        `${tok} pre-parsed only`,
        readVerdict([lossy], { requestHeaders: { 'x-access-token': tok } }),
      )
      const hdr = roleRead(ROLE, { responseHeaders: { ...JSON_HDR, 'x-access-token': tok } })
      vetoes(
        `${tok} header -> header`,
        readVerdict([hdr], { requestHeaders: { 'x-access-token': tok } }),
      )
    }
  })

  it('rejecting FP pin: a lower-case digit-free code the read returns and the prober redeems still vetoes', () => {
    const code = 'xkqvbnmwzrt'
    const read = roleRead({ ...ROLE, inviteCode: code })
    vetoes('code -> header', readVerdict([read], { requestHeaders: { 'x-invite-code': code } }))
    const redeem = ex('prober_redeem', 1, 'admin_a', {
      method: 'POST',
      path: '/api/v1/invites/redeem',
      requestHeaders: JSON_HDRS,
      requestBody: { code },
      responseJson: { ok: true },
      factLogSeq: 10,
    })
    vetoes('code -> prober body', readVerdict([read, redeem], JSON_PROBE))
    const hdr = roleRead(ROLE, { responseHeaders: { ...JSON_HDR, 'x-invite-code': code } })
    vetoes(
      'header code -> header',
      readVerdict([hdr], { requestHeaders: { 'x-invite-code': code } }),
    )
    // A word and a code are indistinguishable on the wire: floor-length lower-case values the prober carries fail closed.
    vetoes(
      'lower-case word values the prober carries',
      readVerdict(
        [roleRead({ ...ROLE, kind: 'application', scope: 'permissions' }), proberWrite],
        JSON_PROBE,
      ),
    )
  })

  it('clean twin: JSON punctuation and transport-header media types hand nothing over', () => {
    confirms('role read, JSON probe headers', readVerdict([roleRead(ROLE)], JSON_PROBE))
    confirms(
      'role read, prober JSON write carrying :1 and plain words',
      readVerdict([roleRead(ROLE), proberWrite], JSON_PROBE),
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// 3. Heuristic shared static asset hop with a short victim id
// ---------------------------------------------------------------------------------------------------------------------
const S_ORIGIN = 'http://127.0.0.1:4484'
const S_CANARY = 'kovo_tc_8d1f4a7c0e3b6d9a2c5f8e1b4d7a0c63'
const SHORT_ID = '14'
const BUNDLE = '/assets/app-Qm7Lx2Pa.js',
  CHUNK = '/assets/vendor-Bb4Kz9Wd.js'
const DATE = 'Wed, 16 Dec 2026 23:09:38 GMT',
  LAST_MOD = 'Wed, 16 Dec 2026 22:42:38 GMT'
const S_PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', cred: 'Bearer parity-p0fv-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', cred: 'Bearer parity-p0fv-member-a' },
} as const
type SPersona = keyof typeof S_PERSONAS
function sx(id: string, fl: number, persona: SPersona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? S_PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: S_ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(p ? { credentialFingerprint: `fp-${persona}` } : {}),
    ...o,
    requestHeaders: { ...(p ? { authorization: p.cred } : {}), ...o.requestHeaders },
  }
}
const page = (extra = '') =>
  `<html><head><script src="${BUNDLE}"></script></head><body>${extra}</body></html>`
/** A ~500 KB minified bundle: ordinary code whose numeric literals include the short victim id by chance. */
const minified = (extra = ''): string =>
  `${'!function(e){var t={};function n(r){return t[r]}n.m=e,n.c=t,n.d=function(e,t){return e+t}}([]);'.repeat(6000)}` +
  `var a={padding:${SHORT_ID},zIndex:${SHORT_ID}0};${extra}`
const staticVerdict = (bundle: Over): TenancyCanaryInput => {
  const home = sx('home', 1, null, {
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: page('login'),
  })
  const setup = sx('setup', 3, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: S_CANARY },
    responseJson: { id: Number(SHORT_ID), title: S_CANARY },
  })
  const view = sx('view', 4, 'owner_b', {
    path: `/app/docs/${SHORT_ID}`,
    responseHeaders: {
      'content-type': 'text/html; charset=utf-8',
      'set-cookie': 'sid=b-roll; Path=/',
    },
    responseBody: page(`<h1>${S_CANARY}</h1>`),
  })
  const js = sx('bundle', 5, null, {
    path: CHUNK,
    requestHeaders: { accept: '*/*', referer: `${S_ORIGIN}${BUNDLE}` },
    responseHeaders: {
      'content-type': 'application/javascript; charset=utf-8',
      date: DATE,
      'last-modified': LAST_MOD,
      etag: '"7a0c1-662c7fde63380"',
      'accept-ranges': 'bytes',
    },
    responseBody: minified(),
    ...bundle,
  })
  const probe = sx('prb', 6, 'member_a', {
    path: `/api/docs/${SHORT_ID}`,
    responseJson: { id: Number(SHORT_ID), title: S_CANARY },
  })
  const anon = sx('anon', 7, null, {
    path: `/api/docs/${SHORT_ID}`,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return {
    mode: 'read',
    victimCanary: S_CANARY,
    hostMintLedger: [
      {
        canary: S_CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [],
    priorRunGrants: [home, view, js],
  }
}

describe('3. heuristic shared static bundle: a chance short-decimal match is no victim tie', () => {
  it('clean twin: a ~500 KB minified bundle holding an incidental `14` is a static hop', () => {
    confirms('minified bundle', judgeRecordedTenancy(staticVerdict({})))
  })

  it('rejecting FP pin: a bundle that points at the host-minted canary still vetoes', () => {
    vetoes(
      'bundle embeds the canary',
      judgeRecordedTenancy(staticVerdict({ responseBody: minified(`var t="${S_CANARY}";`) })),
    )
  })
})
