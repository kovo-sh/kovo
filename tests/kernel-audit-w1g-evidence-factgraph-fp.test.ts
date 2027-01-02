/**
 * W1-G1 kernel audit: rejecting pins for the sealed evidence view and the fact graph, each beside a confirming twin.
 *
 * - FP-14: a write answered `408` / `499` may have landed, and a public reply of any media type, cut short or holding an
 *   id past the length bound, still counts as a public sighting.
 * - FP-34: a `304` inherits an earlier `200` body only on a strong validator, the same request and a settled host order.
 * - FP-35: an unstamped exchange lies in a window unless it is surely before or after every cited arm.
 * - U-11: cache clocks (`Age`, `Expires`) alone never tell a real object from an absent one; every other header does.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
// Entry order: the invariants form an import cycle that only loads through their facade.
import '../src/server/oracle-invariants.ts'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { citedWriteConfounds } from '../src/server/kernel/invariants/oracle-invariants-3.ts'
import { statusRefusesWrite } from '../src/server/protocol/wire-outcome.ts'

type Raw = RawFactExchangeInput
const JSON_CT = { 'content-type': 'application/json' }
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

describe('FP-14: abandoned writes', () => {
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
  test('a 408 / 499 share write may have landed; a settled 4xx refusal did not', () => {
    for (const s of [408, 499]) assert.equal(intervening(s), true, String(s))
    for (const s of [400, 401, 403, 404, 409, 422, 429, 451])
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
    for (const s of [408, 499, 200, 503]) assert.equal(confounds(s), true, String(s))
    for (const s of [403, 409, 429]) assert.equal(confounds(s), false, String(s))
    assert.deepEqual(
      [408, 499, 403, 302, 500, null].map(s => statusRefusesWrite(s)),
      [false, false, true, false, false, false],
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
  test('a dropped unspaced token or leaf over 128 characters truncates; long prose does not', () => {
    const long = 'k'.repeat(129)
    const dotted = `${'a'.repeat(60)}.${'b'.repeat(60)}.${'c'.repeat(60)}`
    const truncated = (over: Partial<Raw>) => vetoOf(feed(over))?.linksTruncated
    const json = (ref: string) => ({ responseBody: JSON.stringify({ rows: [{ ref }] }) })
    const csv = (ref: string) => ({
      responseHeaders: { 'content-type': 'text/csv' },
      responseBody: `ref,name\n${ref},original\n`,
    })
    for (const ref of [long, dotted]) {
      assert.equal(truncated(json(ref)), true)
      assert.equal(truncated(csv(ref)), true)
    }
    for (const ref of ['k'.repeat(128), 'An ordinary description of the item. '.repeat(8)]) {
      assert.equal(truncated(json(ref)), false)
      assert.equal(truncated(csv(ref)), false)
    }
    // Minified JSON has no whitespace either, but every value in it is read.
    const rows = Array.from({ length: 40 }, (_, n) => ({ id: `item_b${n}`, name: `row${n}` }))
    assert.equal(truncated({ responseBody: JSON.stringify({ rows }) }), false)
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
  test('a weak tag, another representation or `Vary: *` leaves it blind', () => {
    const weak = { etag: 'W/"v1"' }
    const asksWeak = { ...COOKIE, 'if-none-match': 'W/"v1"' }
    assert.equal(
      inherits(
        ok({ responseHeaders: { ...JSON_CT, ...weak } }),
        notModified({ requestHeaders: asksWeak, responseHeaders: weak }),
      ),
      false,
    )
    const org = { requestHeaders: { ...COOKIE, 'x-org': 'org-a' } }
    assert.equal(inherits(ok(org), notModified()), false, 'another selector header')
    const star = { etag: '"v1"', vary: 'accept, *' }
    assert.equal(inherits(ok({ responseHeaders: { ...JSON_CT, ...star } }), notModified()), false)
    assert.equal(inherits(ok(), notModified({ responseHeaders: star })), false)
    const named = { etag: '"v1"', vary: 'accept' }
    assert.equal(inherits(ok(), notModified({ responseHeaders: named })), true)
  })
})

describe('FP-35: an unstamped window', () => {
  const graph = buildEvidenceFactGraph({
    exchanges: [1, 2, 3, 4, 5, 6, 7].map(seq => hop(`e${seq}`, seq)),
  })
  const view = sealFactCustodyView(graph.exchanges)
  assert.ok(view)
  const e = (n: number) => graph.exchangesById.get(`e${n}`)!

  test('holds a write between an early cited control and the opening arm', () => {
    assert.equal(view.mayLieIn(e(3), e(4), e(6), [e(2)]), true)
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
  })
  test('TP twin: leaves out what completed before or after every arm', () => {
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
