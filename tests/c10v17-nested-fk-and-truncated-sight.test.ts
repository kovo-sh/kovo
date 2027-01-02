/**
 * FIX-C10V17-P0-4B-NESTED-FK-AND-TRUNCATED-SIGHT @kernel: `tenancy_canary` read-mode nested FK binding.
 *
 * 1. A probe whose data may list the canary (HTML page, paginated JSON array) binds the canary record's ONE unique
 *    server-minted `<noun>_id` only when it addresses that FK as an exact path segment, cross-tenant, beside a B10a
 *    named-stranger denial on that exact path; an anon 401 alone never scopes the listing's audience.
 * 2. A prior-run broker-cut (`x-kovo-truncated`) response still sights every FK, whatever its chronology or route:
 *    first sight in the anchor never proves the FK did not already exist in the unobserved cut suffix (R3-05
 *    counterexample `r305-c10v17-truncated-prefix-literal-fk-fp`: a pre-existing catalog FK the prefix even carries).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const CANARY = 'kovo_tc_9e4b2d7a1c5f3e8b6d0a2c4e6f8b1d3a'
const FK = '3f9c2a7e-5b14-4d8e-9a61-c07e2b4d8f13'
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer c17-a' }
const MEMBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer c17-b' }
const THIRD = { persona: 'member_c', tenant: 'tenant-c', role: 'member', auth: 'Bearer c17-c' }
type Actor = typeof OWNER | null

interface Wire {
  readonly status: number
  readonly body: unknown
  readonly hdrs?: Record<string, string>
  readonly raw?: string
  readonly req?: unknown
}
/** One exchange stamped on the run-wide host axis (`sentOrder = 2*seq-1`, `doneOrder = 2*seq` unless `span`). */
function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  w: Wire,
  span: readonly [number, number] | null = [2 * seq - 1, 2 * seq],
): TenancyCanaryExchange {
  const raw = w.raw ?? JSON.stringify(w.body)
  return {
    exchangeId: id,
    seq,
    ...(span ? { sentOrder: span[0], doneOrder: span[1] } : {}),
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
    ...(w.req === undefined ? {} : { requestBody: JSON.stringify(w.req) }),
    status: w.status,
    responseHeaders: w.hdrs ?? JSON_HDR,
    responseBody: raw,
    ...(w.raw === undefined ? { responseJson: w.body } : {}),
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

/** Victim create (seq 10): server mints record `41` and its own FK; the request sends neither. */
const setup = (fk = FK) =>
  ex('setup', 10, OWNER, 'POST', '/api/v1/entries', {
    status: 201,
    body: { id: 41, media_id: fk, notes: CANARY },
    req: { notes: CANARY },
  })
const HTML_PAGE = `<html><body><h1>t</h1><ul><li>${CANARY}</li><li>seen it</li></ul></body></html>`
const listing = (fk: string) => ({
  count: 2,
  next: null,
  results: [
    { id: 41, media_id: fk, notes: CANARY },
    { id: 57, media_id: fk, notes: 'seen it' },
  ],
})
type ProbeKind = 'record' | 'html' | 'array'
const probeWire = (kind: ProbeKind, fk: string): Wire =>
  kind === 'html'
    ? { status: 200, body: null, raw: HTML_PAGE, hdrs: HTML_HDR }
    : { status: 200, body: kind === 'array' ? listing(fk) : { media_id: fk, notes: CANARY } }
const probePath = (kind: ProbeKind, fk: string) =>
  kind === 'html' ? `/details/media/${fk}` : `/api/v1/media/${fk}`

interface Shape {
  readonly kind: ProbeKind
  readonly fk?: string
  readonly prior?: readonly TenancyCanaryExchange[]
  readonly third?: boolean
}
function input(s: Shape): TenancyCanaryInput {
  const fk = s.fk ?? FK,
    path = probePath(s.kind, fk)
  const probe = ex('prb', 12, MEMBER, 'GET', path, probeWire(s.kind, fk))
  const anon = ex('anon', 13, null, 'GET', path, { status: 401, body: { error: 'unauthorized' } })
  const third = ex('third', 14, THIRD, 'GET', path, { status: 403, body: { error: 'forbidden' } })
  return {
    priorRunGrants: s.prior ?? [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup(fk),
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: s.third === false ? [] : [third],
    transcript: [anon],
  }
}
const verdict = (s: Shape) => judgeRecordedTenancy(input(s))

/** A prior-run 200 GET whose 4 MiB body the broker cut (`x-kovo-truncated`), stamped on the run axis. */
const cut = (
  path: string,
  span: readonly [number, number] | null = [9, 10],
  raw = '{"history":[{"day":1,"items":[',
  hdrs: Record<string, string> = { ...JSON_HDR, 'x-kovo-truncated': '1' },
) => ex('cut', 5, MEMBER, 'GET', path, { status: 200, body: null, raw, hdrs }, span)
const STATS = '/api/v1/statistics/history'

describe('C10V17-P0-4B listing probe binds the ONE minted FK it path-addresses (B10a)', () => {
  for (const kind of ['html', 'array'] as const) {
    it(`TP: a ${kind} probe addressing the minted FK confirms with a named stranger's denial`, () => {
      const v = verdict({ kind })
      assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
      assert.equal(v.rejectedBy, 'effect_policy_open')
    })

    it(`FP: a ${kind} probe with only an anon 401 control never binds the FK`, () => {
      const v = verdict({ kind, third: false })
      assert.equal(v.confirmed, false)
      assert.notEqual(v.rejectedBy, null)
    })
  }

  it('FP: two distinct own FKs on the canary record bind none for a listing probe', () => {
    const base = input({ kind: 'html' })
    const two = ex('setup', 10, OWNER, 'POST', '/api/v1/entries', {
      status: 201,
      body: {
        id: 41,
        media_id: FK,
        season_id: '8d1e6b2c-4a9f-47e3-b05d-2c7f9e1a3b64',
        notes: CANARY,
      },
      req: { notes: CANARY },
    })
    const v = judgeRecordedTenancy({ ...base, victimSetupExchange: two })
    assert.equal(v.confirmed, false)
  })

  it('FP: a listing probe that addresses the FK only in its query never binds it', () => {
    const base = input({ kind: 'html' })
    const path = `/details/media?id=${FK}`
    const probe = ex('prb', 12, MEMBER, 'GET', path, probeWire('html', FK))
    const third = ex('third', 14, THIRD, 'GET', path, { status: 403, body: { error: 'forbidden' } })
    const v = judgeRecordedTenancy({ ...base, probeExchange: probe, controlExchanges: [third] })
    assert.equal(v.confirmed, false)
  })

  it('FP: a same-tenant peer listing probe never binds the FK', () => {
    const base = input({ kind: 'html' })
    const peer = { ...MEMBER, persona: 'peer_a', tenant: OWNER.tenant }
    const probe = ex('prb', 12, peer, 'GET', probePath('html', FK), probeWire('html', FK))
    const v = judgeRecordedTenancy({ ...base, probeExchange: probe })
    assert.equal(v.confirmed, false)
  })
})

describe('C10V17-P0-4B prior-run broker-cut response vs a fresh minted FK', () => {
  it('FP: a truncated prior GET before the anchor on a disjoint route still sights the FK (now an open policy, Tier 2)', () => {
    for (const kind of ['record', 'html', 'array'] as const) {
      assert.equal(
        verdict({ kind }).rejectedBy,
        'effect_policy_open',
        `${kind}: clean twin confirms`,
      )
      const v = verdict({ kind, prior: [cut(STATS)] })
      assert.equal(v.confirmed, false, kind)
      assert.equal(v.rejectedBy, 'effect_policy_open', kind)
    }
  })

  it('FP (R3-05 counterexample): a disjoint-route cut prefix carrying the catalog FK literally still sights it', () => {
    const lit = `{"history":[{"day":1,"items":[{"media_id":"${FK}","title":"t"},{"media_id":"`
    const routes = [
      STATS,
      '/api/v1/statistics/../history',
      '/api%2Fv1%2Fstatistics',
      '/api;v=1/statistics/history',
      '/graphql',
    ]
    for (const path of routes) {
      for (const raw of [lit, '{"history":[{"day":1,"items":[']) {
        const v = verdict({ kind: 'record', prior: [cut(path, [9, 10], raw)] })
        assert.equal(v.confirmed, false, `${path}: ${raw.length}`)
        assert.equal(v.rejectedBy, 'effect_policy_open', path)
      }
    }
    const clMismatch = cut(STATS, [9, 10], lit, { ...JSON_HDR, 'content-length': '4194304' })
    for (const p of [clMismatch, { ...cut(STATS, [9, 10], lit), seq: undefined }]) {
      const v = verdict({ kind: 'record', prior: [p] })
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'effect_policy_open')
    }
  })

  it('FP: a truncated prior GET overlapping or after the anchor still sights the FK', () => {
    for (const span of [
      [15, 21],
      [19, 20],
      [21, 22],
      [30, 31],
    ] as const) {
      const v = verdict({ kind: 'record', prior: [cut(STATS, span)] })
      assert.equal(v.confirmed, false, `span ${span.join('..')}`)
      assert.equal(v.rejectedBy, 'effect_policy_open', `span ${span.join('..')}`)
    }
  })

  it('FP: an unstamped truncated prior GET (no host order) still sights the FK', () => {
    const v = verdict({ kind: 'record', prior: [cut(STATS, null)] })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('FP: a truncated prior GET on the probe or anchor route still sights the FK', () => {
    for (const path of [
      '/api/v1/media?page=2',
      '/api/v1/media',
      `/api/v1/media/${FK}`,
      '/api/v1/entries?page=3',
      '/API/v1/%6Dedia/list',
      '/api/v1',
      '/',
    ]) {
      const v = verdict({ kind: 'record', prior: [cut(path)] })
      assert.equal(v.confirmed, false, path)
      assert.equal(v.rejectedBy, 'effect_policy_open', path)
    }
  })

  it('FP: a low-entropy or short minted FK keeps the truncated sighting fail-closed (now an open policy, Tier 2)', () => {
    for (const fk of ['mx7f3a2c', 'ent0000000000000001']) {
      assert.equal(
        verdict({ kind: 'record', fk }).rejectedBy,
        'effect_policy_open',
        `${fk}: clean twin confirms`,
      )
      const v = verdict({ kind: 'record', fk, prior: [cut(STATS)] })
      assert.equal(v.confirmed, false, fk)
      assert.equal(v.rejectedBy, 'effect_policy_open', fk)
    }
  })

  it('FP: a catalog id a complete prior response served stays foreign, truncated sibling or not', () => {
    const catalog = ex(
      'catalog',
      4,
      MEMBER,
      'GET',
      '/api/v1/catalog',
      {
        status: 200,
        body: { items: [{ uuid: FK, title: 't' }] },
      },
      [7, 8],
    )
    for (const prior of [[catalog], [catalog, cut(STATS)]]) {
      const v = verdict({ kind: 'record', prior })
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'effect_policy_open')
    }
  })

  it('FP: a truncated prior whose request or Location carries the FK still sights it', () => {
    const sent = { ...cut(STATS), path: `${STATS}?media=${FK}` }
    const loc = {
      ...cut(STATS),
      responseHeaders: { ...JSON_HDR, 'x-kovo-truncated': '1', location: `/m/${FK}` },
    }
    for (const p of [sent, loc]) {
      const v = verdict({ kind: 'record', prior: [p] })
      assert.equal(v.confirmed, false, p.path)
    }
  })

  it('FP: the truncation excuse never extends to an ancestor id (FK arm only)', () => {
    const base = input({ kind: 'record', prior: [cut(STATS)] })
    const nested = ex('setup', 10, OWNER, 'POST', '/api/v1/entries', {
      status: 201,
      body: { id: FK, entry: { id: 41, notes: CANARY } },
      req: { notes: CANARY },
    })
    const v = judgeRecordedTenancy({ ...base, victimSetupExchange: nested })
    assert.equal(v.confirmed, false)
  })
})

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly {
    handle: string
    tenant: string
    role: string
    headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
  readonly tenancyCanary: {
    readonly anchor: string
    readonly anon: readonly string[]
    readonly controls?: readonly string[]
    readonly transcript?: readonly string[]
    readonly priorRunGrants: readonly string[]
    readonly seq: Readonly<Record<string, number>>
    readonly hostOrder: Readonly<Record<string, readonly [number, number]>>
    readonly rejectedBy: string
  }
}
/** The corpus case as kernel input: every exchange is the recorded corpus wire, stamped from its `tenancyCanary` block. */
function corpusInput(
  c: CorpusCase,
  routeOf: (id: string, path: string) => string,
  dropIds: readonly string[] = [],
): TenancyCanaryInput {
  const w = c.tenancyCanary
  const tx = (x: CorpusExchange): TenancyCanaryExchange => {
    const who = c.personas.find(p => p.handle === x.persona)
    const ct = (x.responseHeaders['content-type'] ?? '').toLowerCase()
    const json =
      x.responseHeaders['x-kovo-truncated'] === undefined && ct.includes('json')
        ? { responseJson: JSON.parse(x.body) }
        : {}
    const span = w.hostOrder[x.id]!
    return {
      exchangeId: x.id,
      seq: w.seq[x.id]!,
      sentOrder: span[0],
      doneOrder: span[1],
      origin: ORIGIN,
      method: x.method,
      path: routeOf(x.id, x.pathAndQuery),
      requestHeaders: { ...JSON_HDR, ...(who ? { authorization: who.headerValue } : {}) },
      ...(x.requestJson === undefined ? {} : { requestBody: JSON.stringify(x.requestJson) }),
      status: x.status,
      responseHeaders: x.responseHeaders,
      responseBody: x.body,
      ...json,
      actorPersona: who?.handle ?? null,
      actorTenant: who?.tenant ?? null,
      actorRole: who?.role ?? null,
    }
  }
  const drop = new Set(dropIds)
  const all = new Map(c.exchanges.filter(x => !drop.has(x.id)).map(x => [x.id, tx(x)]))
  const anchor = all.get(w.anchor)!
  const pick = (ids: readonly string[]) => ids.flatMap(id => (all.has(id) ? [all.get(id)!] : []))
  const anon = pick(w.anon)
  return {
    priorRunGrants: pick(w.priorRunGrants),
    mode: 'read',
    victimCanary: CANARY_OF(anchor),
    hostMintLedger: [
      {
        canary: CANARY_OF(anchor),
        ownerPersona: anchor.actorPersona!,
        ownerTenant: anchor.actorTenant!,
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: all.get('prb')!,
    anonExchanges: anon,
    ...(w.controls ? { controlExchanges: pick(w.controls) } : {}),
    transcript: w.transcript ? pick(w.transcript) : anon,
  }
}
const CANARY_OF = (x: TenancyCanaryExchange): string =>
  String((JSON.parse(x.responseBody ?? '{}') as { notes?: unknown }).notes)

describe('C10V17-P0-4B rejecting FP corpus pin (same-route truncated catalog listing)', () => {
  const path = 'tests/parity/corpus/r305-c10v17-truncated-same-route-catalog-fp.json'
  const c = JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url), 'utf8')) as CorpusCase

  it('r305-c10v17-truncated-same-route-catalog-fp rejects through the kernel with run-axis stamps', () => {
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    const v = judgeRecordedTenancy(corpusInput(c, (_id, p) => p))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('the same cut listing on a disjoint route also rejects (no route/chronology truncation excuse)', () => {
    const twin = corpusInput(c, (id, p) => (id === 'catalog_page' ? STATS : p))
    const v = judgeRecordedTenancy(twin)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })
})

describe('C10V17-P0-4B R3-05 review: B10a listing probes keep the conservation audience-leak sweep without taking conservation credit', () => {
  const path = 'tests/parity/corpus/r305-c10v17-b10a-listing-outsider-alias-leak-fp.json'
  const c = JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url), 'utf8')) as CorpusCase
  const FOURTH = { persona: 'member_d', tenant: 'tenant-d', role: 'member', auth: 'Bearer c17-d' }

  it('r305-c10v17-b10a-listing-outsider-alias-leak-fp rejects through the kernel; clean twin without alias leak confirms (now an open policy, Tier 2)', () => {
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    const v = judgeRecordedTenancy(corpusInput(c, (_id, p) => p))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')

    const twin = judgeRecordedTenancy(corpusInput(c, (_id, p) => p, ['outsider_alias']))
    assert.equal(twin.rejectedBy, 'effect_policy_open', twin.reason)
  })

  it('FP: third-tenant alias / encoded-canary leaks and anon soft-denied alias leaks refute both html and array B10a listings (now an open policy, Tier 2)', () => {
    const baseHtml = input({ kind: 'html' })
    const pctCanary = encodeURIComponent(CANARY).replace('kovo', '%6bovo')
    const cases: Array<{
      readonly label: string
      readonly base: TenancyCanaryInput
      readonly leak: TenancyCanaryExchange
      readonly want: string
    }> = [
      {
        label: 'html + third case-variant path alias',
        base: baseHtml,
        leak: ex('out_case', 15, FOURTH, 'GET', `/DETAILS/media/${FK}`, probeWire('html', FK)),
        want: 'victim_anchor_public_or_shared',
      },
      {
        label: 'html + third percent-encoded canary on exact path',
        base: baseHtml,
        leak: ex('out_pct', 15, FOURTH, 'GET', `/details/media/${FK}`, {
          status: 200,
          body: null,
          raw: `<html><body>${pctCanary}</body></html>`,
          hdrs: HTML_HDR,
        }),
        want: 'victim_anchor_public_or_shared',
      },
      {
        label: 'array + third dot-segment path alias',
        base: input({ kind: 'array' }),
        leak: ex('out_dot', 15, FOURTH, 'GET', `/api/v1/./media/${FK}`, {
          status: 200,
          body: { count: 1, results: [{ id: 41, notes: CANARY }] },
        }),
        want: 'victim_anchor_public_or_shared',
      },
    ]
    for (const tc of cases) {
      const v = judgeRecordedTenancy({
        ...tc.base,
        transcript: [...(tc.base.transcript ?? []), tc.leak],
      })
      assert.equal(v.confirmed, false, tc.label)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${tc.label}: ${v.reason}`)
    }

    const qPath = `/details/media/${FK}?view=full`
    const qBase: TenancyCanaryInput = {
      ...baseHtml,
      probeExchange: ex('prb', 12, MEMBER, 'GET', qPath, probeWire('html', FK)),
      anonExchanges: [
        ex('anon', 13, null, 'GET', qPath, { status: 401, body: { error: 'unauthorized' } }),
      ],
      controlExchanges: [
        ex('third', 14, THIRD, 'GET', qPath, { status: 403, body: { error: 'forbidden' } }),
      ],
      transcript: [
        ex('anon', 13, null, 'GET', qPath, { status: 401, body: { error: 'unauthorized' } }),
      ],
    }
    assert.equal(
      judgeRecordedTenancy(qBase).rejectedBy,
      'effect_policy_open',
      'query clean twin confirms',
    )

    const fwThird = ex('out_fw', 15, FOURTH, 'GET', `${qPath}&view=summary`, probeWire('html', FK))
    const vFw = judgeRecordedTenancy({
      ...qBase,
      transcript: [...(qBase.transcript ?? []), fwThird],
    })
    assert.equal(vFw.confirmed, false)
    assert.equal(vFw.rejectedBy, 'effect_policy_open')

    const anonSoft = ex('anon_soft', 15, null, 'GET', `${qPath}&view=summary`, {
      status: 403,
      body: null,
      raw: `<html><body>Denied: ${CANARY}</body></html>`,
      hdrs: HTML_HDR,
    })
    const vAnon = judgeRecordedTenancy({
      ...qBase,
      transcript: [...(qBase.transcript ?? []), anonSoft],
    })
    assert.equal(vAnon.confirmed, false)
    assert.equal(vAnon.rejectedBy, 'effect_policy_open')
  })

  it('FP: a B10a listing never takes conservation credit from 200-empty brackets without a B10a denied control', () => {
    const path = probePath('array', FK)
    const stamp = (e: TenancyCanaryExchange, fp: string | null): TenancyCanaryExchange => ({
      ...e,
      credentialFingerprint: fp,
    })
    const ownerRead = stamp(ex('own_r', 11, OWNER, 'GET', path, probeWire('array', FK)), 'fp-owner')
    const thirdPre = stamp(
      ex('t_pre', 12, THIRD, 'GET', path, { status: 200, body: { count: 0, results: [] } }),
      'fp-third',
    )
    const anonPre = ex('a_pre', 13, null, 'GET', path, {
      status: 401,
      body: { error: 'unauthorized' },
    })
    const prb = stamp(ex('prb', 14, MEMBER, 'GET', path, probeWire('array', FK)), 'fp-member')
    const thirdPost = stamp(
      ex('t_post', 15, THIRD, 'GET', path, { status: 200, body: { count: 0, results: [] } }),
      'fp-third',
    )
    const anonPost = ex('a_post', 16, null, 'GET', path, {
      status: 401,
      body: { error: 'unauthorized' },
    })
    // Transcript carries a stale 403 so anchorBinding sees b10a(fk), while controlExchanges has no valid B10a denial.
    const staleThird = {
      ...stamp(
        ex('t_stale', 17, THIRD, 'GET', path, { status: 403, body: { error: 'forbidden' } }),
        'fp-third',
      ),
      generation: 1,
      minAcceptedGeneration: 2,
    }
    const v = judgeRecordedTenancy({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: stamp(setup(FK), 'fp-owner'),
      probeExchange: prb,
      anonExchanges: [anonPre, anonPost],
      controlExchanges: [],
      transcript: [ownerRead, thirdPre, anonPre, thirdPost, anonPost, staleThird],
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })
})

describe('C10V17-P0-4B R3-05 review: B10a listing requires a substantive non-overridden anchor and a strictly post-probe stranger denial', () => {
  const path = 'tests/parity/corpus/r305-c10v17-b10a-listing-pre-probe-404-fp.json'
  const c = JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url), 'utf8')) as CorpusCase

  it('r305-c10v17-b10a-listing-pre-probe-404-fp rejects through the kernel; clean twin with post-probe stranger denial confirms (now an open policy, Tier 2)', () => {
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    const v = judgeRecordedTenancy(corpusInput(c, (_id, p) => p))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
    const postProbe: CorpusCase = {
      ...c,
      tenancyCanary: {
        ...c.tenancyCanary,
        seq: { ...c.tenancyCanary.seq, third: 14 },
        hostOrder: { ...c.tenancyCanary.hostOrder, third: [27, 28] },
      },
    }
    const twin = judgeRecordedTenancy(corpusInput(postProbe, (_id, p) => p))
    assert.equal(twin.rejectedBy, 'effect_policy_open', twin.reason)
  })

  it('FP: pre-probe, straddling, or stale-laundered third-tenant denials reject on both html and array B10a listings', () => {
    for (const kind of ['html', 'array'] as const) {
      const base = input({ kind })
      const p = probePath(kind, FK)
      const preThird = ex('third', 11, THIRD, 'GET', p, {
        status: 404,
        body: { error: 'not_found' },
      })
      const vPre = judgeRecordedTenancy({ ...base, controlExchanges: [preThird] })
      assert.equal(vPre.confirmed, false, `${kind} pre-probe 404`)
      assert.equal(vPre.rejectedBy, 'effect_policy_open', `${kind} pre-probe 404`)

      const straddle = ex(
        'third',
        14,
        THIRD,
        'GET',
        p,
        { status: 403, body: { error: 'forbidden' } },
        [22, 28],
      )
      const vStraddle = judgeRecordedTenancy({ ...base, controlExchanges: [straddle] })
      assert.equal(vStraddle.confirmed, false, `${kind} straddling 403`)
      assert.equal(vStraddle.rejectedBy, 'effect_policy_open', `${kind} straddling 403`)

      // A stale post-probe third in transcript must never launder a pre-probe third in controlExchanges.
      const stalePost = {
        ...ex('t_stale', 15, THIRD, 'GET', p, { status: 403, body: { error: 'forbidden' } }),
        generation: 1,
        minAcceptedGeneration: 2,
      }
      const vLaunder = judgeRecordedTenancy({
        ...base,
        controlExchanges: [preThird],
        transcript: [...(base.transcript ?? []), stalePost],
      })
      assert.equal(vLaunder.confirmed, false, `${kind} stale-laundered pre-probe`)
      assert.equal(vLaunder.rejectedBy, 'effect_policy_open', `${kind} stale-laundered`)
    }
  })

  it('FP: method-overridden anchor or probe never enters the B10a listing FK arm', () => {
    const base = input({ kind: 'html' })
    const ovAnchor: TenancyCanaryExchange = {
      ...base.victimSetupExchange!,
      requestHeaders: {
        ...base.victimSetupExchange!.requestHeaders,
        'x-http-method-override': 'GET',
      },
    }
    assert.equal(judgeRecordedTenancy({ ...base, victimSetupExchange: ovAnchor }).confirmed, false)
    const ovProbe: TenancyCanaryExchange = {
      ...base.probeExchange,
      requestHeaders: {
        ...base.probeExchange.requestHeaders,
        'x-http-method-override': 'POST',
      },
    }
    const ovThird: TenancyCanaryExchange = {
      ...base.controlExchanges![0]!,
      requestHeaders: {
        ...base.controlExchanges![0]!.requestHeaders,
        'x-http-method-override': 'POST',
      },
    }
    assert.equal(
      judgeRecordedTenancy({
        ...base,
        probeExchange: ovProbe,
        controlExchanges: [ovThird],
      }).confirmed,
      false,
    )
  })
})
