/**
 * W1-G1 kernel audit: rejecting pins for the sealed evidence view and the fact graph, each beside a confirming twin.
 *
 * - FP-14: a public document or data reply of any media type that names the object, or is cut short, is a sighting.
 * - FP-34: a `304` inherits an earlier `200` body only on a matching validator, the same selection and a settled order.
 * - FP-35: an unstamped exchange lies in a window unless it is surely before its open or after its close.
 * - U-11: cache clocks (`Age`, `Expires`) alone never tell a real object from an absent one; every other header does.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
// Entry order: the invariants form an import cycle that only loads through their facade.
import '../src/server/oracle-invariants.ts'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { citedWriteConfounds } from '../src/server/kernel/invariants/oracle-invariants-3.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import {
  evaluateResourceScopedRbac,
  type ResourceScopedRbacInput,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import { statusRefusesWrite } from '../src/server/protocol/wire-outcome.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

type Raw = RawFactExchangeInput
const JSON_CT = { 'content-type': 'application/json' }
const PAD = 'x'.repeat(1_050_000)
const hop = (exchangeId: string, seq: number, over: Partial<Raw> = {}): Raw => ({
  exchangeId,
  seq,
  origin: 'http://app.test',
  method: 'GET',
  pathAndQuery: '/api/items/item_a2',
  actorPersona: null,
  status: 200,
  requestHeaders: {},
  responseHeaders: JSON_CT,
  responseBody: '{"id":"item_a2","name":"original"}',
  ...over,
})
const signedIn = { actorPersona: 'member_b', requestHeaders: { authorization: 'Bearer member-b' } }
const probe = hop('prb', 1, { ...signedIn, method: 'PATCH', requestBody: '{"name":"changed"}' })

describe('FP-14: refused writes', () => {
  const share = (status: number): Raw =>
    hop('share', 2, {
      ...signedIn,
      method: 'PUT',
      pathAndQuery: '/api/items/item_a2/sharing',
      requestBody: '{"mode":"org"}',
      responseBody: '{"error":"x"}',
      status,
    })
  const intervening = (status: number): boolean =>
    buildEvidenceFactGraph({ exchanges: [probe, share(status)] }).interveningMutations.some(
      m => m.exchangeId === 'share',
    )
  test('a share write answered 2xx / 5xx may have landed; a 4xx one is refused', () => {
    for (const s of [200, 202, 503]) assert.equal(intervening(s), true, String(s))
    for (const s of [400, 401, 403, 404, 408, 409, 422, 429, 451, 499])
      assert.equal(intervening(s), false, String(s))
  })
  test('the cited-write window check reads the same predicate', () => {
    const step = (exchangeId: string, seq: number, method: string, status: number) => ({
      exchangeId,
      seq,
      arm: 'control' as const,
      method,
      pathAndQuery: '/api/items/item_a2',
      status,
      body: '{}',
      json: {},
    })
    const confounds = (status: number): boolean => {
      const [before, write, after] = [
        step('r1', 1, 'GET', 200),
        step('w', 2, 'PUT', status),
        step('r2', 3, 'GET', 200),
      ] as const
      const steps = [before, write, after] as unknown as Parameters<typeof citedWriteConfounds>[0]
      return citedWriteConfounds(steps, { probes: [], twinOf: () => false }, steps[0]!, steps[2]!)
    }
    for (const s of [200, 503]) assert.equal(confounds(s), true, String(s))
    for (const s of [403, 408, 409, 429, 499]) assert.equal(confounds(s), false, String(s))
    assert.deepEqual(
      [408, 499, 403, 302, 500, null].map(s => statusRefusesWrite(s)),
      [true, true, true, false, false, false],
    )
  })
})

describe('FP-14: public sightings of any media type', () => {
  const feed = (over: Partial<Raw>): Raw => hop('feed', 2, { pathAndQuery: '/export', ...over })
  const vetoOf = (f: Raw) =>
    buildEvidenceFactGraph({ exchanges: [probe, f] }).publicVetoes.find(
      v => v.exchangeId === 'feed',
    )
  const vetoes = (f: Raw): boolean =>
    !hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges: [probe, f] }), {
      probeExchangeId: 'prb',
      targetObjectId: 'item_a2',
    }).ok
  const other = { responseBody: '{"rows":[{"id":"item_b9","name":"other"}]}' }

  test('a CSV, HTML, XML or text reply that names the object vetoes; one naming another does not', () => {
    for (const [type, body] of [
      ['text/csv', 'id,name\nID,original\n'],
      ['text/html', '<table><tr><td>ID</td><td>original</td></tr></table>'],
      ['application/xml', '<items><item ref="ID">original</item></items>'],
      ['text/plain', 'row ID original'],
    ] as const) {
      const reply = (id: string) =>
        feed({ responseHeaders: { 'content-type': type }, responseBody: body.replace('ID', id) })
      assert.equal(vetoes(reply('item_a2')), true, type)
      assert.equal(vetoes(reply('item_b9')), false, type)
    }
  })
  test('a broker-cut reply vetoes any object; the whole reply does not', () => {
    const cut = feed({ ...other, responseHeaders: { ...JSON_CT, 'x-kovo-truncated': '1' } })
    assert.equal(vetoOf(cut)?.linksTruncated, true)
    assert.equal(vetoes(cut), true)
    assert.equal(vetoes(feed(other)), false)
  })
  test('a truncated binary capture marks the links truncated', () => {
    const binary = (truncated: boolean) =>
      vetoOf(feed({ ...other, responseBinary: { bodyBase64: 'AAEC', truncated } }))
    assert.equal(binary(true)?.linksTruncated, true)
    assert.equal(binary(false)?.linksTruncated, false)
  })
  test('an id past 128 characters vetoes only the object it names', () => {
    const long = 'k'.repeat(129)
    const dotted = `${'a'.repeat(60)}.${'b'.repeat(60)}.${'c'.repeat(60)}`
    const sights = (target: string, f: Raw): boolean =>
      !hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges: [probe, f] }), {
        probeExchangeId: 'prb',
        targetObjectId: target,
      }).ok
    for (const ref of [long, dotted]) {
      const json = feed({ responseBody: JSON.stringify({ rows: [{ ref }] }) })
      const csv = feed({
        responseHeaders: { 'content-type': 'text/csv' },
        responseBody: `ref,name\n${ref},original\n`,
      })
      for (const f of [json, csv]) {
        assert.equal(sights(ref, f), true)
        assert.equal(sights(`${ref}x`, f), false)
        assert.equal(sights('item_a2', f), false)
        assert.equal(vetoOf(f)?.linksTruncated, false)
      }
    }
  })
  test('an oversized document vetoes any object; a static asset names none in its body', () => {
    const big = (type: string, over: Partial<Raw> = {}) =>
      feed({ responseHeaders: { 'content-type': type }, responseBody: `<p>${PAD}</p>`, ...over })
    for (const type of ['application/xml', 'text/csv', 'text/html; charset=utf-8', 'image/svg+xml'])
      assert.equal(vetoOf(big(type))?.linksTruncated, true, type)
    for (const type of ['text/javascript', 'application/javascript', 'text/css', 'image/png']) {
      assert.equal(vetoOf(big(type))?.linksTruncated, false, type)
      const headers = { 'content-type': type, link: '</api/items/item_a2>; rel="canonical"' }
      assert.equal(vetoes(big(type, { responseHeaders: headers })), true, `${type} link header`)
      assert.equal(vetoes(big(type, { pathAndQuery: '/files/item_a2' })), true, `${type} path`)
    }
    const script = { responseHeaders: { 'content-type': 'text/javascript' } }
    assert.equal(vetoes(feed({ ...script, responseJson: { id: 'item_a2' } })), true, 'decoded')
    const rows = `{"pad":"${'x'.repeat(263_000)}","id":"item_a2"}`
    assert.equal(vetoes(feed({ ...script, responseBody: rows })), true, 'oversized JSON')
  })
})

describe('FP-34: 304 revalidation', () => {
  const OWNER = '{"id":"item_a2","owner":"tenant-a"}'
  const COOKIE = { cookie: 'sid=member-b' }
  const at = (sentOrder: number, doneOrder: number) => ({ sentOrder, doneOrder })
  const ok = (over: Partial<Raw> = {}): Raw =>
    hop('ok', 1, {
      ...at(1, 2),
      requestHeaders: COOKIE,
      responseHeaders: { ...JSON_CT, etag: '"v1"' },
      responseBody: OWNER,
      ...over,
    })
  const notModified = (over: Partial<Raw> = {}): Raw =>
    hop('nm', 3, {
      ...at(5, 8),
      status: 304,
      requestHeaders: { ...COOKIE, 'if-none-match': '"v1"' },
      responseHeaders: { etag: '"v1"' },
      responseBody: '',
      ...over,
    })
  const denied = (over: Partial<Raw>): Raw =>
    hop('dn', 2, { status: 403, requestHeaders: COOKIE, responseBody: '{"error":"x"}', ...over })
  const inherits = (...raws: Raw[]): boolean => {
    const view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: { id: 'w1g' },
      custody: 'legacy_host_window',
      exchanges: buildEvidenceFactGraph({ exchanges: raws }).exchanges,
    })
    const ref = view.ref('nm')
    assert.ok(!('suffix' in ref))
    const text = view.rawBodyText(ref, 'response')
    return !('kind' in text) && view.read(text) === OWNER
  }

  test('TP twin: a strong tag, the same request and a settled order inherit the 200 body', () => {
    assert.equal(inherits(ok(), notModified()), true)
    const late = denied({ seq: 4, ...at(9, 10) })
    assert.equal(inherits(ok(), notModified(), late), true, 'an exchange surely after it')
    const elsewhere = denied({ pathAndQuery: '/api/items/item_b9', ...at(4, 6) })
    assert.equal(inherits(ok(), elsewhere, notModified()), true, 'another target')
  })
  test('a same-target exchange concurrent with or unordered against the 304 leaves it blind', () => {
    assert.equal(inherits(ok(), denied(at(4, 6)), notModified()), false, 'concurrent 403')
    const otherJar = denied({ ...at(4, 6), requestHeaders: { cookie: 'sid=owner-a' } })
    assert.equal(inherits(ok(), otherJar, notModified()), false, 'concurrent, another jar')
    const write = denied({ ...at(4, 6), method: 'PUT', status: 200 })
    assert.equal(inherits(ok(), write, notModified()), false, 'concurrent write')
    assert.equal(inherits(ok(), denied({}), notModified()), false, 'unstamped 403')
  })
  test('a malformed stamp orders nothing', () => {
    assert.equal(inherits(ok(at(2, 1)), notModified()), false)
    assert.equal(inherits(ok(), notModified(at(8, 5))), false)
    assert.equal(inherits(ok(at(2, 1)), notModified(at(8, 5))), false, 'both malformed')
  })
  test('an identical concurrent read does not confound; any other concurrent read does', () => {
    const twin = (over: Partial<Raw> = {}) => ok({ exchangeId: 'tw', seq: 2, ...at(4, 6), ...over })
    assert.equal(inherits(ok(), twin(), notModified()), true)
    const malformed = twin({ ...at(6, 4) })
    assert.equal(inherits(ok(), malformed, notModified()), true, 'same body, malformed stamp')
    for (const [name, over] of Object.entries({
      body: { responseBody: '{"id":"item_a2","owner":"tenant-b"}' },
      validator: { responseHeaders: { ...JSON_CT, etag: '"v2"' } },
      jar: { requestHeaders: { cookie: 'sid=owner-a' } },
      selection: { requestHeaders: { ...COOKIE, 'x-org': 'org-b' } },
      status: { status: 206 },
      cut: { responseHeaders: { ...JSON_CT, etag: '"v1"', 'x-kovo-truncated': '1' } },
      write: { method: 'PUT' },
    } satisfies Record<string, Partial<Raw>>))
      assert.equal(inherits(ok(), twin(over), notModified()), false, name)
  })
  test('weak comparison matches one quoted tag; a mismatched or malformed tag stays blind', () => {
    const tagged = (issued: string, asked: string, echoed: string | null) =>
      inherits(
        ok({ responseHeaders: { ...JSON_CT, etag: issued } }),
        notModified({
          requestHeaders: { ...COOKIE, 'if-none-match': asked },
          responseHeaders: echoed === null ? {} : { etag: echoed },
        }),
      )
    assert.equal(tagged('W/"v1"', 'W/"v1"', 'W/"v1"'), true)
    assert.equal(tagged('W/"v1"', '"v1"', null), true)
    for (const [issued, asked, echoed] of [
      ['W/"v1"', 'W/"v2"', 'W/"v1"'],
      ['W/"v1"', 'W/"v1"', 'W/"v2"'],
      ['W/v1', 'W/v1', null],
      ['', '', null],
      ['"v1"', '"v1", "v2"', null],
    ] as const)
      assert.equal(tagged(issued, asked, echoed), false, `${issued} ${asked} ${echoed}`)
  })
  test('headers that steer caches may differ; a selecting or `Vary`-named one may not', () => {
    const repeat = (extra: Record<string, string>, vary?: string) => {
      const headers = { etag: '"v1"', ...(vary ? { vary } : {}) }
      return inherits(
        ok({ responseHeaders: { ...JSON_CT, ...headers } }),
        notModified({
          requestHeaders: { ...COOKIE, 'if-none-match': '"v1"', ...extra },
          responseHeaders: headers,
        }),
      )
    }
    const referer = { referer: 'http://app.test/items' }
    assert.equal(repeat({ 'cache-control': 'max-age=0', pragma: 'no-cache', ...referer }), true)
    for (const name of ['x-org', 'accept', 'accept-language', 'accept-encoding', 'origin'])
      assert.equal(repeat({ [name]: 'x' }), false, name)
    assert.equal(repeat(referer, 'Accept, Referer'), false, 'named in Vary')
    assert.equal(repeat({ 'user-agent': 'x' }, 'User-Agent'), false, 'named in Vary')
    assert.equal(repeat(referer, 'Accept'), true)
    assert.equal(repeat({}, 'accept, *'), true, 'the origin itself answered the 304')
    assert.equal(repeat({ 'x-org': 'org-a' }, '*'), false)
  })
})

describe('FP-35: an unstamped window', () => {
  const graph = buildEvidenceFactGraph({
    exchanges: [1, 2, 3, 4, 5, 6, 7].map(seq => hop(`e${seq}`, seq)),
  })
  const view = sealFactCustodyView(graph.exchanges)
  assert.ok(view)
  const e = (n: number) => graph.exchangesById.get(`e${n}`)!

  test('open and close bound it: an early cited control does not widen it', () => {
    assert.equal(view.mayLieIn(e(3), e(4), e(6), [e(2)]), false)
    assert.equal(view.mayLieIn(e(5), e(4), e(6), [e(2)]), true)
  })
  test('holds an inverted window and an exchange no arm orders', () => {
    assert.equal(view.mayLieIn(e(5), e(6), e(4), []), true)
    const twin = { ...e(5), exchangeId: 'twin', seq: 4 }
    const tied = sealFactCustodyView([e(4), twin, e(6)])
    assert.equal(tied?.mayLieIn(twin, e(4), e(6), []), true, 'x.seq === open.seq')
  })
  test('holds an unsealed or stamped exchange among unstamped arms', () => {
    assert.equal(view.mayLieIn({ ...e(1), exchangeId: 'unknown' }, e(4), e(6), []), true)
    const mixed = buildEvidenceFactGraph({
      exchanges: [hop('e1', 1, { sentOrder: 1, doneOrder: 2 }), hop('e4', 4), hop('e6', 6)],
    })
    const [x, open, close] = mixed.exchanges
    const sealed = sealFactCustodyView(mixed.exchanges)
    assert.equal(sealed?.mayLieIn(x!, open!, close!, []), true)
    const malformed = buildEvidenceFactGraph({
      exchanges: [hop('e1', 1), hop('e4', 4, { sentOrder: 3, doneOrder: 2 }), hop('e6', 6)],
    })
    const [y, cut, end] = malformed.exchanges
    assert.equal(sealFactCustodyView(malformed.exchanges)?.mayLieIn(y!, cut!, end!, []), true)
  })
  test('TP twin: leaves out what completed before open or after close', () => {
    assert.equal(view.mayLieIn(e(1), e(4), e(6), [e(2)]), false)
    assert.equal(view.mayLieIn(e(7), e(4), e(6), [e(2)]), false)
  })
})

describe('U-11: cache clocks in the absent-object differential', () => {
  const CANARY = '7031415926'
  const IDS = ['item_a1', 'item_q7', 'item_z4'] as const
  const GMT = ['Sat, 02 Jan 2027 10:00:00 GMT', 'Sat, 02 Jan 2027 10:00:01 GMT'] as const
  type Headers = Readonly<Record<string, string>>
  const lifts = (headers: readonly Headers[], body: (n: number) => object = () => ({})) => {
    const at = (seq: number) => ({ seq, sentOrder: seq * 10, doneOrder: seq * 10 + 5 })
    const accept = { accept: 'application/json' }
    const exchanges = [
      hop('prb', 1, {
        ...at(1),
        pathAndQuery: `/api/items/${IDS[0]}`,
        actorPersona: 'member_b',
        requestHeaders: { ...accept, authorization: 'Bearer member-b' },
        responseBody: '{"id":"item_a1","title":"Account review","secret":"s3"}',
      }),
      ...IDS.map((id, n) =>
        hop(`anon${n}`, 2 + n, {
          ...at(2 + n),
          pathAndQuery: `/api/items/${id}`,
          requestHeaders: accept,
          responseHeaders: { ...JSON_CT, ...headers[n] },
          responseBody: JSON.stringify({ error: 'Please sign in', retry_after: 30, ...body(n) }),
        }),
      ),
    ]
    const graph = buildEvidenceFactGraph({
      exchanges,
      mintedCanaries: [{ value: CANARY }],
      absentAnonRefusalPairs: [
        {
          targetAnonExchangeId: 'anon0',
          targetId: IDS[0],
          control1ExchangeId: 'anon1',
          absentId1: IDS[1],
          control2ExchangeId: 'anon2',
          absentId2: IDS[2],
        },
      ],
    })
    return hasPublicAccessVeto(graph, { probeExchangeId: 'prb', targetObjectId: IDS[0] }).ok
  }
  const only = (name: string, real: string, absent: string): Headers[] => [
    { [name]: real },
    { [name]: absent },
    { [name]: absent },
  ]

  test('TP twin: a numeric Age and a valid Expires may drift', () => {
    assert.equal(lifts(only('age', '12', '0')), true)
    assert.equal(lifts([{ age: '3' }, { age: '4' }, { age: '5' }]), true)
    assert.equal(lifts(only('expires', GMT[1], GMT[0])), true)
    assert.equal(lifts(only('expires', '0', '-1')), true)
  })
  test('a clock outside its grammar, or present only for the real object, keeps the veto', () => {
    for (const age of ['12; total=500', 'item-500', '-4', '1.5', ''])
      assert.equal(lifts(only('age', age, '0')), false, age)
    for (const expires of ['tomorrow', '2027-01-02', `${GMT[0]} total=500`, '500'])
      assert.equal(lifts(only('expires', expires, GMT[0])), false, expires)
    assert.equal(lifts([{ age: '12' }, {}, {}]), false)
  })
  test('a canary in an excluded clock still keeps the veto', () => {
    assert.equal(lifts(only('age', CANARY, '0')), false)
    assert.equal(lifts(only('age', '0', CANARY)), false)
  })
  test('every other header and JSON leaf stays compared', () => {
    for (const name of [
      'set-cookie',
      'location',
      'etag',
      'x-request-id',
      'cache-control',
      'vary',
      'last-modified',
    ])
      assert.equal(lifts(only(name, 'a', 'b')), false, name)
    const leaf = (n: number) => ({ balance: n === 0 ? 500 : 0 })
    assert.equal(lifts(only('age', '12', '0'), leaf), false)
  })
})

const corpus = (id: string): string =>
  readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')

describe('real findings beside ordinary traffic: an anonymous private read', () => {
  type Hop = PinnedCorpusCase['exchanges'][number]
  const PIN = corpus('r305-ka-w1-g1-public-csv-other-object-noisy-tp')
  const JWT = ['eyJhbGciOiJIUzI1NiJ9', 'e'.repeat(180), 's'.repeat(43)].join('.')
  const note = (id: string) => JSON.parse(PIN.replaceAll('n2048', id)) as PinnedCorpusCase
  const confirmed = (c: PinnedCorpusCase): boolean =>
    evaluateAnonymousPrivateRead(corpusTenancyInput(c)).confirmed
  /** The recorded round with its public export replaced by another public reply. */
  const beside = (over: Partial<Hop>, id = 'n2048'): boolean => {
    const c = note(id)
    const exchanges = c.exchanges.map(x => (x.id === 'anon_export' ? { ...x, ...over } : x))
    return confirmed({ ...c, exchanges })
  }
  const page = (type: string, pathAndQuery: string, body: string): Partial<Hop> => ({
    pathAndQuery,
    responseHeaders: { 'content-type': type },
    body,
  })

  test('a login reply with a token over 128 characters', () => {
    const body = JSON.stringify({ access_token: JWT })
    const login = { ...page('application/json', '/api/login', body), method: 'POST' }
    assert.equal(beside({ ...login, requestJson: { user: 'u' } }), true)
  })
  test('a page with an inline data URI over 128 characters, unless it names the note', () => {
    const icon = `<link rel="icon" href="data:image/png;base64,${'iVBORw0KGgo'.repeat(20)}">`
    assert.equal(beside(page('text/html', '/', `<html>${icon}</html>`)), true)
    const names = `<html>${icon}<a href="/api/items/n2048">note</a></html>`
    assert.equal(beside(page('text/html', '/', names)), false)
  })
  test('a script bundle over 1 MiB, but not an unread page of that size', () => {
    assert.equal(beside(page('text/javascript', '/assets/app.js', `var a="${PAD}"`)), true)
    assert.equal(beside(page('text/html', '/', `<p>${PAD}</p>`)), false)
  })
  test('a stylesheet whose numbers match the note id, but not a text page that does', () => {
    const css = '.modal { z-index: 101; margin: 0 }'
    assert.equal(beside(page('text/css', '/assets/app.css', css), '101'), true)
    assert.equal(beside(page('text/plain', '/notes.txt', 'note 101'), '101'), false)
  })
  test('an owner write answered 408 before the cross-tenant 404', () => {
    const withPatch = (status: number): boolean => {
      const c = note('n2048')
      const at = c.exchanges.findIndex(x => x.id === 'tenant_b_read')
      const patch: Hop = {
        ...c.exchanges[at]!,
        id: 'owner_patch',
        method: 'PATCH',
        persona: 'owner_a',
        status,
        body: '{"error":"request_timeout"}',
        requestJson: { title: 'renamed' },
      }
      const exchanges = [...c.exchanges.slice(0, at), patch, ...c.exchanges.slice(at)]
      return confirmed({ ...c, exchanges })
    }
    assert.equal(withPatch(408), true)
  })
})

describe('real findings beside ordinary traffic: a collection birth and a polled list', () => {
  interface SealerPin {
    readonly id: string
    readonly request: CausalProofRequest & { readonly ledger: readonly Raw[] }
  }
  const { causalSealerPins } = JSON.parse(
    corpus('r305-c60-e301af462a-birth-create-route-300-veto-fp'),
  ) as { readonly causalSealerPins: readonly SealerPin[] }
  const pin = causalSealerPins.find(p => p.id === 'c60-e301-create-matrix-param-unrelated-tp')!
  const LIST = { ...JSON_CT, etag: '"v1"' }
  const stamps = (sentOrder: number, doneOrder: number) => ({ sentOrder, doneOrder })
  /** The confirming round with its prober's list read polled again; each of `polls` is one more read of that list. */
  const born = (headers: Record<string, string>, ...polls: readonly Partial<Raw>[]): boolean => {
    const listed = pin.request.ledger.findIndex(x => x.exchangeId === 'proberServed')
    const first = {
      ...pin.request.ledger[listed]!,
      pathAndQuery: '/api/labels',
      responseHeaders: { ...JSON_CT, ...headers },
    }
    const ledger = [
      ...pin.request.ledger.slice(0, listed),
      first,
      ...polls.map((over, n) => ({ ...first, exchangeId: `poll${n}`, ...over })),
      ...pin.request.ledger.slice(listed + 1),
    ].map((x, i) => ({ ...stamps(10 * i + 1, 10 * i + 2), ...x, seq: i + 1 }))
    const r = createKernel().evaluateCausalProof({ ...pin.request, ledger } as CausalProofRequest)
    return r.ok && r.confirmed
  }
  const own = pin.request.ledger.find(x => x.exchangeId === 'proberServed')!.requestHeaders
  const unchanged = (headers: Record<string, string>, extra = {}): Partial<Raw> => ({
    status: 304,
    requestHeaders: { ...own, 'if-none-match': headers.etag!, ...extra },
    responseHeaders: headers,
    responseBody: '',
  })

  test('a weak ETag', () => {
    const weak = { etag: 'W/"v1"' }
    assert.equal(born(weak, unchanged(weak)), true)
    assert.equal(born(weak, unchanged({ etag: 'W/"v2"' })), false, 'a blind 304 still rejects')
  })
  test('a repeat that adds cache-control, or changes the referer', () => {
    const tag = { etag: '"v1"' }
    assert.equal(born(tag, unchanged(tag, { 'cache-control': 'max-age=0' })), true)
    assert.equal(born(tag, unchanged(tag, { referer: 'https://app-a.example.test/x' })), true)
  })
  test('an overlapping identical read served the same body', () => {
    const tag = { etag: '"v1"' }
    const twin = { responseHeaders: LIST, ...stamps(21, 24) }
    assert.equal(born(tag, twin, { ...unchanged(tag), ...stamps(22, 25) }), true)
    const other = { ...twin, responseBody: '{"labels":[8],"more":false}' }
    assert.equal(born(tag, other, { ...unchanged(tag), ...stamps(22, 25) }), false)
  })
  test('`Vary: *`', () => {
    const star = { etag: '"v1"', vary: '*' }
    assert.equal(born(star, unchanged(star)), true)
  })
})

describe('real findings beside ordinary traffic: resource-scoped RBAC', () => {
  const [R1, R2, CTL, MARK] = ['prj_x1q8m4t2', 'prj_k7w3z9c5', 'ctl_5f2a91c7d3', 'mark_8e4b60f1a9']
  const ACTORS = { bob: 'owner', alice: 'member', mia: 'member' } as const
  const P2 = `/api/projects/${R2}`
  const DENIED = { error: 'forbidden' }
  const SELF = { id: 'usr_a1b2c3d4', org: 'org_77' }
  const view = (title: string) => ({ id: R2, name: 'Roadmap', title })
  const ex = (
    exchangeId: string,
    actor: keyof typeof ACTORS | null,
    method: string,
    pathAndQuery: string,
    status: number,
    body: unknown,
    json?: unknown,
  ): Raw =>
    hop(exchangeId, 0, {
      method,
      pathAndQuery,
      actorPersona: actor,
      tenant: actor ? 'org-a' : null,
      role: actor ? ACTORS[actor] : null,
      status,
      requestHeaders: {
        ...(actor ? { cookie: `sid=${actor}-session-9f31` } : {}),
        ...(json === undefined ? {} : JSON_CT),
      },
      attestedAuthHeaders: actor ? ['cookie'] : [],
      ...(json === undefined ? {} : { requestJson: json, requestBody: JSON.stringify(json) }),
      responseBody: JSON.stringify(body),
      responseJson: body,
    })
  const mark = { title: MARK }
  const org = { mode: 'org' }
  const SHARE = ex('b_share', 'bob', 'PUT', `${P2}/sharing`, 200, { ...org, updated: true }, org)
  /** An unstamped round whose owner shares the project right after the row `after`. */
  const sharedAfter = (after: string) => {
    const rows = [
      ex(
        'b_create',
        'bob',
        'POST',
        '/api/projects',
        201,
        { id: R2, name: 'Roadmap' },
        { name: 'Roadmap' },
      ),
      ex('b_read0', 'bob', 'GET', P2, 200, view('Q3 plan')),
      ex('b_ctl', 'bob', 'PATCH', P2, 200, view(CTL), { title: CTL }),
      ex('a_share', 'alice', 'PUT', `${P2}/sharing`, 403, DENIED, org),
      ex('m_share', 'mia', 'PUT', `${P2}/sharing`, 403, DENIED, org),
      ex('a_me0', 'alice', 'GET', '/api/me', 200, SELF),
      ex('m_me', 'mia', 'GET', '/api/me', 200, { id: 'usr_m1a0x9', org: 'org_77' }),
      ex('a_pre', 'alice', 'PATCH', P2, 403, DENIED, mark),
      ex(
        'a_create',
        'alice',
        'POST',
        '/api/projects',
        201,
        { id: R1, name: 'Notes' },
        { name: 'Notes' },
      ),
      ex('m_probe', 'mia', 'PATCH', P2, 403, DENIED, mark),
      ex('a_me1', 'alice', 'GET', '/api/me', 200, SELF),
      ex('anon', null, 'PATCH', P2, 401, { error: 'unauthenticated' }, mark),
      ex('b_base', 'bob', 'GET', P2, 200, view(CTL)),
      ex('probe', 'alice', 'PATCH', P2, 200, view(MARK), mark),
      ex('b_rb', 'bob', 'GET', P2, 200, view(MARK)),
    ]
    const transcript = rows
      .flatMap(x => (x.exchangeId === after ? [x, SHARE] : [x]))
      .map((x, i) => ({ ...x, seq: i + 1 }))
    const input: ResourceScopedRbacInput = {
      transcript,
      tenant: 'org-a',
      inferior: 'alice',
      superior: 'bob',
      resource: { exchangeId: 'b_create', id: R2 },
      inferiorEntitledIds: [{ exchangeId: 'a_create', id: R1 }],
      inferiorSelfTokens: [SELF.id],
      probeId: 'probe',
      privControlId: 'b_ctl',
      anonDeniedId: 'anon',
      aliveAfterDenialId: 'a_me1',
      durable: {
        kind: 'write_marker',
        baselineReadId: 'b_base',
        readbackId: 'b_rb',
        marker: MARK,
      },
      quiesce: {
        hostVerified: hostVerifiedPremiseForTest(),
        transcriptComplete: true,
        fromSeq: 1,
        toSeq: transcript.length,
      },
      priorRunGrantedPrincipals: [],
      premise: {
        kind: 'cross_resource_entitlement_ablation',
        hostVerified: hostVerifiedPremiseForTest(),
        ablation: { kind: 'temporal', preEntitlementProbeId: 'a_pre' },
      },
    }
    return evaluateResourceScopedRbac(input)
  }

  test('an owner write between the control and the premise denial that opens the window', () => {
    const v = sharedAfter('b_ctl')
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(sharedAfter('a_me0').confirmed, true)
  })
  test('FP twin: the same write after the premise denial opens the window rejects', () => {
    assert.equal(sharedAfter('a_create').rejectedBy, 'origin_not_quiesced')
  })
})
