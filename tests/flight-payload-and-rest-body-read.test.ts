/**
 * W3-05 (rung 1, pure): a `2xx` React Flight stream past the host body ceiling is unread (`host_ceiling`), never a target
 * error, and a REST body that is no field record names its own reading, so two different array or XML requests are never
 * one object. The same replies and bodies in a readable shape keep their meaning.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { readFlightRows, readFlightStream } from '../src/server/core/http/flight-framing.ts'
import { readFlightPayload } from '../src/server/core/http/flight-payload-read.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { assessPublicness } from '../src/server/proof-kernel/publicness.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import {
  foldOutcome,
  outcomeIsOk,
  outcomeIsRefusalControl,
} from '../src/server/protocol/wire-outcome.ts'
import { MAX_JSON_PARSE_CHARS } from '../src/server/protocol/wire-payload.ts'
import {
  namesNoObject,
  namesProbedObject,
  objectArgsOf,
  decodedRequestOf,
  isRefusedProbe,
  servesAnonymously,
  wirePeerDenialsOf,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const PAD = 'n'.repeat(65_536)
const FLIGHT = { 'content-type': 'text/x-component' }
const flight = (row: string): string => `0:{"a":"$@1","f":"","b":"build"}\n1:${row}\n`
const record = (notes: string): string => flight(JSON.stringify({ id: 9, notes }))

const ACTION: ProtocolRequestInput = {
  method: 'POST',
  path: '/items',
  headers: { 'next-action': 'a'.repeat(40), 'content-type': 'text/plain;charset=UTF-8' },
  body: '[9]',
}
const RSC: ProtocolRequestInput = { method: 'GET', path: '/items/9', headers: { rsc: '1' } }
const REQUESTS = [
  ['next-action', ACTION],
  ['rest', RSC],
] as const

describe('Flight replies', () => {
  for (const [transport, req] of REQUESTS) {
    const decode = (body: string, status = 200, extra: Record<string, string> = {}) =>
      decodeProtocolResponse(req, { status, headers: { ...FLIGHT, ...extra }, body })

    test(`${transport}: a 2xx stream past the ceiling is host_ceiling and folds ambiguous`, () => {
      const d = decode(record(PAD))
      assert.equal(d.transport, transport)
      assert.equal(d.outcome, 'host_ceiling')
      assert.equal(d.outcome === 'host_ceiling' && d.ceiling, 'flight_oversized')
      const o = foldOutcome({
        status: 200,
        method: req.method ?? 'GET',
        pathAndQuery: req.path,
        requestHeaders: req.headers,
        requestBody: typeof req.body === 'string' ? req.body : null,
        responseHeaders: FLIGHT,
        responseBody: record(PAD),
      })
      assert.equal(o.kind, 'ambiguous')
      assert.equal(outcomeIsOk(o), false)
      assert.equal(outcomeIsRefusalControl(o), false)
    })

    test(`${transport}: under the ceiling each stream keeps its outcome`, () => {
      const ok = decode(record('short'))
      assert.equal(ok.outcome, 'ok')
      assert.deepEqual(ok.outcome === 'ok' && ok.dataPayload, { id: 9, notes: 'short' })
      assert.equal(decode(flight('E{"digest":"123"}')).outcome, 'error')
      assert.equal(decode(flight('{"error":"FORBIDDEN"}')).outcome, 'denied')
      assert.equal(decode('0:{"a":"$@1"}\n1:Tffff,cut').outcome, 'error')
      const cycle = decode(flight('{"self":"$1"}'))
      assert.equal(cycle.outcome, 'error')
      const repeated = decode(`${record('one')}1:{"id":10}\n`)
      assert.equal(repeated.outcome, 'ok')
      assert.equal(repeated.hasSubstantiveData, false)
    })

    test(`${transport}: what the target stated outside the body stands at any size`, () => {
      assert.notEqual(decode(record(PAD), 500).outcome, 'host_ceiling')
      assert.notEqual(decode(record(PAD), 403).outcome, 'host_ceiling')
    })
  }

  test('an action redirect header outranks an oversized body', () => {
    const to = (target: string) =>
      decodeProtocolResponse(ACTION, {
        status: 200,
        headers: { ...FLIGHT, 'x-action-redirect': target },
        body: record(PAD),
      }).outcome
    assert.equal(to('/login'), 'denied')
    assert.equal(to('/items'), 'error')
  })

  test('each unread stream names its reason, and the legacy row read still refuses both cuts', () => {
    const read = (body: string, strict = true) =>
      readFlightPayload({ status: 200, headers: FLIGHT, body }, strict)
    assert.deepEqual(read(record(PAD)), { kind: 'unread', reason: 'host_ceiling' })
    assert.deepEqual(read('1:Tffff,cut'), { kind: 'unread', reason: 'cut_mid_chunk' })
    assert.deepEqual(read(flight('{"self":"$1"}')), {
      kind: 'unread',
      reason: 'ref_overflow_or_cycle',
    })
    assert.deepEqual(read(flight('{"x":"$7"}')), { kind: 'unread', reason: 'dangling_ref' })
    assert.deepEqual(read(`${record('a')}1:{"id":1}\n`), {
      kind: 'unread',
      reason: 'ambiguous_row_id',
    })
    assert.deepEqual(read(flight('E{"digest":"1"}')), { kind: 'target_error' })
    assert.equal(readFlightStream(PAD + PAD).kind, 'host_ceiling')
    assert.deepEqual(readFlightRows(PAD + PAD), { rows: [], truncated: true, unframed: 0 })
    assert.equal(readFlightRows('1:Tffff,cut').truncated, true)
  })
})

const base = {
  origin: 'http://app-a.test',
  responseHeaders: { 'content-type': 'application/json' },
  status: 200,
  responseBody: '{"id":9,"total":41}',
  actorPersona: 'member_a',
  actorTenant: 't-a',
  actorRole: 'member',
  isAnonymous: false,
}
const search = (
  contentType: string,
  requestBody: string,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...base,
  exchangeId: 'probe',
  seq: 2,
  method: 'POST',
  path: '/api/search',
  requestHeaders: { 'content-type': contentType },
  requestBody,
  ...over,
})

describe('corroboration over Flight replies', () => {
  const page = (body: string, over: Partial<KisFact> = {}): KisFact => ({
    ...base,
    exchangeId: 'probe',
    seq: 2,
    method: 'POST',
    path: '/items',
    requestHeaders: { ...ACTION.headers },
    requestBody: '[9]',
    responseHeaders: FLIGHT,
    responseBody: body,
    ...over,
  })
  const anon = {
    exchangeId: 'anon',
    seq: 1,
    actorPersona: null,
    actorTenant: null,
    isAnonymous: true,
  }

  test('TP: an oversized action reply is no refusal of the probe', () => {
    assert.equal(isRefusedProbe(page(record(PAD))), false)
    assert.equal(isRefusedProbe(page(flight('{"error":"FORBIDDEN"}'))), true)
  })
  test('clean twin: an oversized anonymous action reply keeps the object public', () => {
    assert.equal(servesAnonymously(page(record(PAD), anon)), true)
    assert.equal(servesAnonymously(page(flight('{"error":"FORBIDDEN"}'), anon)), false)
  })
})

describe('publicness of a route answered by Flight', () => {
  const step = (id: string, over: Partial<ImpactStep>): ImpactStep =>
    ({
      id,
      arm: 'control',
      method: 'GET',
      route: '/items/9',
      pathAndQuery: '/items/9',
      origin: 'http://app-a.test',
      status: 200,
      requestHeaders: {},
      actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      ...over,
    }) as ImpactStep
  const probe = step('probe', {
    arm: 'probe',
    actor: { handle: 'member_b', role: 'member', tenant: 't-b', auth: 'cookie', sameSite: null },
    responseHeaders: FLIGHT,
    body: record('short'),
    json: { id: 9, notes: 'short' },
  })
  const isPublic = (over: Partial<ImpactStep>): boolean =>
    assessPublicness({ steps: [step('anon', over), probe], probe }).public

  test('clean twin: an oversized anonymous Flight page may be the very payload, so the veto stands', () => {
    assert.equal(isPublic({ responseHeaders: FLIGHT, body: record(PAD) }), true)
  })
  test('TP: an anonymous 200 login shell or a real refusal is no public read', () => {
    const shell = `<!doctype html><title>Sign in</title><form action="/login">${PAD}</form>`
    assert.equal(isPublic({ responseHeaders: { 'content-type': 'text/html' }, body: shell }), false)
    assert.equal(isPublic({ status: 403, responseHeaders: FLIGHT, body: record(PAD) }), false)
  })
})

describe('REST request bodies', () => {
  const bodyRead = (contentType: string | null, body?: unknown) => {
    const op = decodeProtocolRequest({
      method: 'POST',
      path: '/api/search?page=2',
      headers: contentType === null ? {} : { 'content-type': contentType },
      body,
    })
    assert.equal(op.transport, 'rest')
    return op.transport === 'rest' ? op.bodyRead : null
  }
  const part = (head: string): string => `--b\r\n${head}\r\n\r\n7\r\n--b--\r\n`
  const multipart = 'multipart/form-data; boundary=b'
  const unread = (reason: string) => ({ kind: 'unread', reason })

  test('every body shape names its reading', () => {
    assert.deepEqual(bodyRead(null), { kind: 'none' })
    assert.deepEqual(bodyRead('application/json', '  '), { kind: 'none' })
    assert.deepEqual(bodyRead('application/json', '{"id":1}'), { kind: 'fields' })
    assert.deepEqual(bodyRead(null, { id: 1 }), { kind: 'fields' })
    assert.deepEqual(bodyRead('application/x-www-form-urlencoded', 'id=1'), { kind: 'fields' })
    assert.deepEqual(bodyRead(multipart, part('Content-Disposition: form-data; name="id"')), {
      kind: 'fields',
    })
    assert.deepEqual(bodyRead('application/json', '[1,2]'), { kind: 'document', value: [1, 2] })
    assert.deepEqual(bodyRead('application/json', '7'), { kind: 'document', value: 7 })
    assert.deepEqual(bodyRead(null, [1]), { kind: 'document', value: [1] })
    assert.deepEqual(bodyRead('application/xml', '<id>1</id>'), unread('other_media_type'))
    assert.deepEqual(bodyRead('application/json', '{"id":'), unread('malformed_json'))
    assert.deepEqual(
      bodyRead('application/json', '[{"id":1,"id":2}]'),
      unread('json_duplicate_key'),
    )
    assert.deepEqual(bodyRead('multipart/form-data', part('X: y')), unread('multipart_undecodable'))
    assert.deepEqual(bodyRead(multipart, part('X: y')), unread('multipart_undecodable'))
    const past = 'n'.repeat(MAX_JSON_PARSE_CHARS + 1)
    assert.deepEqual(bodyRead('application/json', `["${past}"]`), unread('oversized'))
    assert.deepEqual(bodyRead(multipart, past), unread('oversized'))
  })

  test('the kernel-facing fidelity of an array or XML body stays exact', () => {
    for (const body of ['[1]', '<id>1</id>'])
      assert.deepEqual(
        decodeProtocolRequest({ method: 'POST', path: '/api/search', body }).fidelity,
        { kind: 'exact' },
      )
  })

  const JSON_TYPE = 'application/json'
  const peerOf = (type: string, body: string): KisFact =>
    search(type, body, { exchangeId: 'peer', seq: 0, actorPersona: 'member_b', status: 403 })
  const denialsOf = (peer: KisFact, probe: KisFact): number =>
    wirePeerDenialsOf(exportSnapshotOf([peer, probe, ...rankedAbove(peer, probe)], 'probe'), probe)
      .length

  test('clean twin: the refusal of another array or XML request restricts nobody here', () => {
    for (const [type, mine, theirs] of [
      [JSON_TYPE, '[9]', '[10]'],
      ['application/xml', '<id>9</id>', '<id>10</id>'],
    ] as const) {
      const [probe, peer] = [search(type, mine), peerOf(type, theirs)]
      const snapshot = exportSnapshotOf([peer, probe], 'probe')
      assert.equal(namesProbedObject(snapshot, peer, probe), false)
      assert.equal(namesNoObject(probe), false)
      assert.equal(denialsOf(peer, probe), 0)
    }
    const xml = search('application/xml', '<id>9</id>')
    assert.equal(objectArgsOf(xml, decodedRequestOf(xml)), null)
  })

  test('TP: the refusal of the same array, record or empty request still restricts the probe', () => {
    for (const body of ['[9]', '{"id":9}', ''])
      assert.equal(denialsOf(peerOf(JSON_TYPE, body), search(JSON_TYPE, body)), 1, body)
    assert.equal(namesNoObject(search(JSON_TYPE, '')), true)
  })
})
