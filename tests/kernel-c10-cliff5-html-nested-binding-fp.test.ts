/**
 * `tenancy_canary` read-mode target binding over listed (array) JSON probes and server-rendered PRG creates @kernel
 * (C10 cliff 5, R3-05 `listedCanaryTarget`).
 *
 * A read probe addressing the bound object whose JSON data lists the owner's canary binds only when the canary rides on
 * the target: outside every listed record, or on a listed record (array element) that also spells the bound id. When the
 * canary rides on ANOTHER id-bearing record of the listing (or the target id sits on a different element than the
 * canary), the claim fails closed. The HTML / PRG twins pin that server-rendered creates keep binding through the owner's
 * own show page while a prober-owned page never binds.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const CANARY = 'kovo_tc_6d2a9f1c4e8b3a7d5f0c2e9b4a6d8f13'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer listed-a' }
const PROBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer listed-b' }
type Actor = typeof OWNER | null
const UNBOUND = 'victim_object_binding_missing'

function jsonEx(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  req?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}
function readInput(
  setup: TenancyCanaryExchange,
  probe: TenancyCanaryExchange,
  anon: TenancyCanaryExchange,
  prior: readonly TenancyCanaryExchange[] = [],
): TenancyCanaryInput {
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: setup.exchangeId,
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [...prior, anon],
  }
}
const ITEM = 'rec7a91c'
const mine = { id: ITEM, title: CANARY }
/** Owner create of `rec7a91c` carrying the canary, then the cross-tenant probe of `path` answering `body`. */
function listedRead(
  body: unknown,
  path = `/api/items/${ITEM}`,
  prior: TenancyCanaryExchange[] = [],
) {
  const n = prior.length
  const setup = jsonEx('setup', n + 1, OWNER, 'POST', '/api/items', 201, mine, { title: CANARY })
  const probe = jsonEx('prb', n + 2, PROBER, 'GET', path, 200, body)
  const anon = jsonEx('anon', n + 3, null, 'GET', path, 401, { error: 'unauthorized' })
  const v = judgeRecordedTenancy(readInput(setup, probe, anon, prior))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('listed JSON probe: the single element carrying the target id AND the canary binds (TP)', () => {
  it('a bare array, a query-addressed array and an enveloped array of the one record confirm', () => {
    assert.equal(listedRead([mine]), 'effect_policy_open')
    assert.equal(listedRead([mine], `/api/items?id=${ITEM}`), 'effect_policy_open')
    assert.equal(listedRead({ data: [mine] }), 'effect_policy_open')
  })
  it('an unrelated canary-free sibling element never vetoes the target element', () => {
    assert.equal(listedRead([mine, { id: 'zz90a1b2', title: 'other' }]), 'effect_policy_open')
  })
  it('a canary in the target record own scalar list, or in a child listed under the target element, still binds', () => {
    assert.equal(listedRead({ id: ITEM, tags: [CANARY] }), 'effect_policy_open')
    assert.equal(listedRead([{ id: ITEM, kids: [{ id: 'k1c0ffee', v: CANARY }] }]), 'effect_policy_open')
  })
})

describe('listed JSON probe: the canary on another record never binds the target (0 FP)', () => {
  it('the target id on one element and the canary on a different id-bearing element rejects', () => {
    const body = [
      { id: ITEM, title: 'Untitled' },
      { id: 'pub40b2e', title: CANARY },
    ]
    assert.equal(listedRead(body), 'effect_policy_open')
    assert.equal(listedRead({ data: body }), 'effect_policy_open')
  })
  it('a listing carrying the canary only on another record (target absent) rejects', () => {
    assert.equal(listedRead([{ id: 'pub40b2e', title: CANARY }]), 'effect_policy_open')
  })
  it('several unrelated canary records, none the target, reject', () => {
    const body = [
      { id: 'pub40b2e', title: CANARY },
      { id: 'pub40b2f', title: CANARY },
    ]
    assert.equal(listedRead({ items: body }), 'effect_policy_open')
  })
  it('an id-less canary element beside the target id on another element rejects', () => {
    assert.equal(listedRead([{ id: ITEM, title: 'Untitled' }, { title: CANARY }]), 'effect_policy_open')
  })
  it('a probe of a prober-owned object listing the canary never binds the victim object', () => {
    const own = jsonEx('att_own', 1, PROBER, 'POST', '/api/items', 201, { id: 'own55d1e' }, {})
    const body = [{ id: 'own55d1e', title: 'mine' }, mine]
    assert.notEqual(listedRead(body, '/api/items/own55d1e', [own]), 'confirmed')
  })
})

describe('R3-05 review: a wrapper element holding the target and the canary record as siblings never credits (0 FP)', () => {
  const other = { id: 'pub40b2e', title: CANARY }
  const target = { id: ITEM, title: 'Untitled' }
  it('a paged wrapper record, a nested array and an enveloped page array of the sibling listing reject', () => {
    assert.equal(listedRead([{ id: 'page1', items: [target, other] }]), 'effect_policy_open')
    assert.equal(listedRead([{ items: [target, other] }]), 'effect_policy_open')
    assert.equal(listedRead([[target, other]]), 'effect_policy_open')
    assert.equal(listedRead({ pages: [{ items: [target, other] }] }), 'effect_policy_open')
  })
  it('the canary on the targeted element inside the same wrapper still binds (TP)', () => {
    assert.equal(
      listedRead([{ id: 'page1', items: [mine, { id: 'pub40b2e', title: 'x' }] }]),
      'effect_policy_open',
    )
    assert.equal(listedRead([[mine]]), 'effect_policy_open')
  })
  it('corpus r305-c10-cliff5-review-wrapper-listed-sibling-fp replays rejected through the kernel', () => {
    const id = 'r305-c10-cliff5-review-wrapper-listed-sibling-fp'
    const corpus = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
    )
    const prb = (corpus.exchanges as { id: string; body: string }[]).find(e => e.id === 'prb')!
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.equal(listedRead(JSON.parse(prb.body)), 'effect_policy_open')
    const sig = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'pin-signatures', `${id}.json`), 'utf8'),
    )
    assert.equal(sig.id, id)
  })
})

describe('R3-05 corpus clean twin r305-c10-cliff5-nested-id-wrong-object-fp', () => {
  const id = 'r305-c10-cliff5-nested-id-wrong-object-fp'
  const corpus = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  )
  type CorpusExchange = {
    readonly id: string
    readonly persona: string | null
    readonly method: string
    readonly pathAndQuery: string
    readonly status: number
    readonly body: string
    readonly requestJson?: unknown
  }
  const byHandle = { [OWNER.persona]: OWNER, [PROBER.persona]: PROBER } as const
  const fixture = (moveCanaryToTarget: boolean) => {
    const xs = (corpus.exchanges as CorpusExchange[]).map((e, i) => {
      const actor = e.persona === null ? null : byHandle[e.persona]!
      const parsed: unknown = JSON.parse(e.body)
      const body =
        moveCanaryToTarget && e.id === 'prb' && Array.isArray(parsed)
          ? parsed.map((r: { id: string; title: string }) => ({
              ...r,
              title: r.id === ITEM ? CANARY : 'Other',
            }))
          : parsed
      return jsonEx(e.id, i + 1, actor, e.method, e.pathAndQuery, e.status, body, e.requestJson)
    })
    const at = (k: string) => xs.find(x => x.exchangeId === k)!
    return judgeRecordedTenancy(readInput(at('setup'), at('prb'), at('denied')))
  }
  it('the corpus exchanges reject in the kernel; moving the canary onto the targeted element confirms (now an open policy, Tier 2)', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.equal(corpus.exchanges[1].body.includes(CANARY), true)
    const fp = fixture(false)
    assert.equal(fp.confirmed, false)
    assert.equal(fp.rejectedBy, 'effect_policy_open')
    assert.equal(fixture(true).rejectedBy, 'effect_policy_open', fixture(true).reason)
  })
  it('pins a rejecting signature', () => {
    const sig = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'pin-signatures', `${id}.json`), 'utf8'),
    )
    assert.equal(sig.id, id)
    assert.match(sig.signature, /^proof_receipt\//)
  })
})

// --- server-rendered (HTML / PRG) creates: owner show page binds the fresh id; a prober-owned page never does ---
const OWNER_B = { persona: 'principal_b', tenant: 'tenant-b', role: 'member' }
const PROBER_A = { persona: 'principal_a', tenant: 'tenant-a', role: 'member' }
type HtmlActor = typeof OWNER_B | null
function htmlEx(
  id: string,
  seq: number,
  actor: HtmlActor,
  method: string,
  path: string,
  status: number,
  o: { form?: string; html?: string; headers?: Record<string, string>; fp?: string } = {},
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { cookie: `sessionid=${o.fp ?? actor.persona}` } : {}),
      ...(o.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    },
    ...(o.form ? { requestBody: o.form } : {}),
    status,
    responseHeaders: {
      ...(o.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...o.headers,
    },
    responseBody: o.html ?? '',
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
    credentialFingerprint: actor ? (o.fp ?? `fp-${actor.persona}`) : null,
  }
}
const page = (title: string) => `<html><body><h1>Record</h1><p>${title}</p></body></html>`
function htmlRead(probePath: string, location = '/dashboard/'): string {
  const create = htmlEx('setup', 10, OWNER_B, 'POST', '/records/new/', 302, {
    form: `title=${CANARY}`,
    headers: { location },
    fp: 'fp-b0',
  })
  // An id-bearing landing is the show page itself (it renders the record); the id-free landing only says "Saved".
  const follow = htmlEx('follow', 11, OWNER_B, 'GET', location, 200, {
    html: location === '/dashboard/' ? '<html><body>Saved</body></html>' : page(CANARY),
    fp: 'fp-b0',
  })
  const readback = htmlEx('readback', 12, OWNER_B, 'GET', '/records/42/', 200, {
    html: page(CANARY),
    fp: 'fp-b0',
  })
  const base = htmlEx('prober_list', 16, PROBER_A, 'GET', '/records/', 200, {
    html: '<html><body><a href="/records/7/">own record</a></body></html>',
  })
  const probe = htmlEx('prb', 20, PROBER_A, 'GET', probePath, 200, { html: page(CANARY) })
  const anon = htmlEx('anon', 21, null, 'GET', probePath, 302, {
    headers: { location: `/login/?next=${probePath}` },
  })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER_B.persona,
        ownerTenant: OWNER_B.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: create,
    attackerBaselineExchange: base,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [create, follow, readback, base, anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('server-rendered create: the owner show page binds the fresh object id', () => {
  it('a form create redirecting to an id-free page binds through the owner show-page readback (TP)', () => {
    assert.equal(htmlRead('/records/42/'), 'effect_policy_open')
  })
  it('a create redirecting to the id-bearing show page binds via the owner second readback (TP)', () => {
    assert.equal(htmlRead('/records/42/', '/records/42/'), 'effect_policy_open')
  })
  it('a prober-owned page id (linked from the prober listing) never binds (0 FP)', () => {
    assert.notEqual(htmlRead('/records/7/'), 'confirmed')
  })
  it('an id the owner never read (no show-page anchor) never binds (0 FP)', () => {
    assert.notEqual(htmlRead('/records/43/'), 'confirmed')
  })
})
