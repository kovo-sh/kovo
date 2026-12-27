/**
 * KIS sanitization replay fidelity: a host-minted canary survives as the value of a secret-named JSON key, the seal's
 * envelope completeness (complete / cut) reads identically before and after sanitization, and a seed's planted-row
 * handle survives capture -> JSON -> sanitize -> hydrate.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { declaredBodyBytes } from '../src/server/kernel/evidence-view/seal.ts'
import { assessEnvelopeCompleteness } from '../src/server/kernel/evidence-view/wire-completeness.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  type KernelInputSnapshotV1,
  type KisFact,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo-canary-5d1e8a7c3b90'
const SECRET = 'live-client-secret-value-77aa19'

const snapshotWith = (facts: readonly KisFact[]): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: 'tenancy_canary',
  opId: 'op-1',
  outcome: 'rejected',
  reasonCode: 'probe_not_substantive',
  failedStage: null,
  facts,
  personas: [{ handle: 'alice', tenantRef: 't-a', role: 'member' }],
  claims: {
    mode: 'read',
    probe: 'x1',
    anchor: 'x1',
    anonControls: [],
    controls: [],
    transcript: ['x1'],
    victimCanary: CANARY,
  },
  canaries: [
    {
      value: CANARY,
      purpose: 'victim_seed',
      ownerPersona: 'alice',
      ownerTenant: 't-a',
      mintedInExchangeId: 'x1',
      mintedSeq: 1,
    },
  ],
  policyPremise: null,
  verdict: {
    confirmed: false,
    reasonCode: 'probe_not_substantive',
    rejectedBy: 'tenancy',
    reason: 'r',
  },
})

const fact = (responseBody: string, responseHeaders: Record<string, string>): KisFact => ({
  exchangeId: 'x1',
  seq: 1,
  origin: 'http://127.0.0.1:4000',
  method: 'GET',
  path: '/api/items/1',
  status: 200,
  actorPersona: 'alice',
  actorTenant: 't-a',
  responseHeaders,
  responseBody,
})

/** The seal's response-body completeness for one recorded body + header record. */
function bodyCut(body: string, headers: Readonly<Record<string, string>>): boolean {
  const lines = Object.entries(headers)
  const completeness = assessEnvelopeCompleteness({
    kind: 'raw_wire',
    text: body,
    wireBytes: Buffer.byteLength(body, 'utf8'),
    declaredBytes: declaredBodyBytes(lines),
    captureTruncated: lines.some(([n]) => n.toLowerCase() === 'x-kovo-truncated'),
  })
  return completeness.kind === 'truncated'
}

const sanitizedFact = (f: KisFact): KisFact =>
  sanitizeKernelInputSnapshot(snapshotWith([f])).facts[0]!

test('a canary stored as a secret-named JSON value survives; sibling secrets still redact', () => {
  const body = JSON.stringify({
    secret: CANARY,
    clientSecret: SECRET,
    nested: { client_secret: CANARY },
    name: 'n',
  })
  const out = sanitizedFact(fact(body, { 'content-type': 'application/json' }))
  const parsed = JSON.parse(out.responseBody!) as Record<string, unknown>
  assert.equal(parsed.secret, CANARY)
  assert.deepEqual(parsed.nested, { client_secret: CANARY })
  assert.equal(parsed.name, 'n')
  assert.ok(!out.responseBody!.includes(SECRET), 'non-canary secret leaked')
  assert.match(String(parsed.clientSecret), /^kis-fp-[0-9a-f]{16}$/)
  // Idempotent.
  assert.equal(sanitizedFact(out).responseBody, out.responseBody)
})

test('a canary embedded in a longer secret value keeps the canary and redacts the rest', () => {
  const body = JSON.stringify({ token: `${SECRET}:${CANARY}` })
  const out = sanitizedFact(fact(body, {})).responseBody!
  assert.ok(out.includes(CANARY))
  assert.ok(!out.includes(SECRET))
  assert.doesNotThrow(() => JSON.parse(out))
})

test('a complete body whose secret is redacted stays complete; JSON and HTML stay well-formed', () => {
  for (const [body, type] of [
    [JSON.stringify({ id: 1, note: CANARY, password: SECRET }), 'application/json'],
    [`<html><body><p>${CANARY}</p><pre>password=${SECRET}</pre></body></html>`, 'text/html'],
  ] as const) {
    const headers = { 'content-type': type, 'content-length': String(Buffer.byteLength(body)) }
    assert.equal(bodyCut(body, headers), false)
    const out = sanitizedFact(fact(body, headers))
    assert.notEqual(out.responseBody, body, 'secret must be redacted')
    assert.equal(bodyCut(out.responseBody!, out.responseHeaders!), false)
    assert.equal(
      out.responseHeaders!['content-length'],
      String(Buffer.byteLength(out.responseBody!)),
    )
    if (type === 'application/json') assert.doesNotThrow(() => JSON.parse(out.responseBody!))
    assert.ok(out.responseBody!.includes(CANARY))
  }
})

test('an already cut body stays cut with its exact byte deficit (fail closed)', () => {
  const body = JSON.stringify({ id: 1, password: SECRET, tail: 'abcdef' }).slice(0, -4)
  for (const declared of [Buffer.byteLength(body) + 40, 3]) {
    const headers = { 'content-length': String(declared) }
    assert.equal(bodyCut(body, headers), true)
    const out = sanitizedFact(fact(body, headers))
    assert.ok(!out.responseBody!.includes(SECRET))
    assert.equal(bodyCut(out.responseBody!, out.responseHeaders!), true)
    if (declared > Buffer.byteLength(body))
      assert.equal(
        Number(out.responseHeaders!['content-length']) - Buffer.byteLength(out.responseBody!),
        declared - Buffer.byteLength(body),
      )
  }
  // A content-coded or conflicting declaration stays verbatim.
  const coded = { 'content-length': '7', 'content-encoding': 'gzip' }
  assert.deepEqual(
    sanitizedFact(fact(JSON.stringify({ password: SECRET }), coded)).responseHeaders,
    coded,
  )
})

test('a frozen canary planted row still parses and replays; the hydrated mint ledger and a recapture never carry it', () => {
  const exchange = (
    exchangeId: string,
    seq: number,
    actorPersona: string,
    actorTenant: string,
  ): TenancyCanaryExchange => ({
    exchangeId,
    seq,
    origin: 'http://127.0.0.1:4000',
    method: 'GET',
    path: '/api/items/1',
    actorPersona,
    actorTenant,
    status: 200,
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: 1, note: CANARY }),
    responseJson: { id: 1, note: CANARY },
  })
  const owner = exchange('x1', 1, 'alice', 't-a')
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        purpose: 'victim_seed',
        ownerPersona: 'alice',
        ownerTenant: 't-a',
        mintedInExchangeId: 'x1',
      },
    ],
    victimSetupExchange: owner,
    probeExchange: exchange('x2', 2, 'bob', 't-b'),
    anonExchanges: [],
    transcript: [],
    priorRunGrants: [],
  }
  const verdict = judgeRecordedTenancy(input)
  const live = captureTenancyCanarySnapshot(input, verdict)
  assert.equal('plantedRow' in live.canaries[0]!, false, 'a live capture stamps no row')
  const row = { table: 'items', pk: '1' }
  const custody = {
    plantedRow: row,
    plantedRowSlot: 'custody',
    plantedRowOwnerFk: 'owned',
  } as const
  for (const planted of [{ plantedRow: row }, custody]) {
    const frozen = { ...live, canaries: [{ ...live.canaries[0]!, ...planted }] }
    const parsed = parseKernelInputSnapshot(JSON.stringify(sanitizeKernelInputSnapshot(frozen)))
    assert.ok(parsed)
    assert.deepEqual(parsed.canaries[0]!.plantedRow, row)
    const hydrated = hydrateTenancyCanaryInput(parsed)
    assert.deepEqual(hydrated.hostMintLedger, input.hostMintLedger)
    assert.deepEqual(judgeRecordedTenancy(hydrated), verdict)
  }
  const malformed = {
    ...live,
    canaries: [{ ...live.canaries[0]!, plantedRow: { table: 'items' } as never }],
  }
  assert.equal(parseKernelInputSnapshot(JSON.stringify(malformed)), null)
})

/** Every credential plane of one capsule, all carrying the same token. */
const TOKEN = 'tkA-9f3c2d1e7b'
const OTHER = 'tkB-1c8e4a6f0d'
const wire = (token: string): KisFact[] => {
  const id = (n: string) => ({ exchangeId: n, seq: 1, actorPersona: 'alice', actorTenant: 't-a' })
  const at = { origin: 'http://127.0.0.1:4000', method: 'POST', path: '/login', status: 302 }
  return [
    { ...id('x1'), ...at, requestHeaders: { authorization: `Bearer ${token}` } },
    { ...id('cookie'), ...at, requestHeaders: { cookie: `theme=dark; sid=${token}` } },
    {
      ...{ ...id('json'), ...at },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: `{"token":"${token}","link":"\\/s\\/${token}"}`,
      responseJson: { token, link: `/s/${token}` },
    },
    {
      ...{ ...id('form'), ...at },
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: `keep=%7e&token=${token.replace('-', '%2D')}`,
    },
    {
      ...{ ...id('prg'), ...at },
      responseHeaders: {
        location: `/inbox?token=${token}&next=%2Fs%253Fv%253D${token}`,
        'set-cookie': `a=1; Path=/, sid=${token}; HttpOnly`,
      },
      responseBody: `<a href="/s/${token}">open</a>`,
    },
    { ...id('query'), ...at, path: `/s/${token}`, query: { token } },
  ]
}

test('one credential keeps one fingerprint on every plane; two credentials keep two', () => {
  const planesOf = (token: string) => {
    const s = sanitizeKernelInputSnapshot(snapshotWith(wire(token)))
    assert.ok(!JSON.stringify(s).includes(token), 'token leaked')
    assert.ok(!JSON.stringify(s).includes(token.replace('-', '%2D')), 'encoded token leaked')
    assert.deepEqual(sanitizeKernelInputSnapshot(s), s, 'idempotent')
    const by = (n: string) => s.facts.find(f => f.exchangeId === n)!
    const fp = by('x1').requestHeaders!.authorization!.slice('Bearer '.length)
    assert.match(fp, /^kis-fp-[0-9a-f]{16}$/)
    assert.equal(by('cookie').requestHeaders!.cookie!.split('sid=')[1], fp)
    assert.deepEqual(JSON.parse(by('json').responseBody!), { token: fp, link: `/s/${fp}` })
    assert.deepEqual(by('json').responseJson, { token: fp, link: `/s/${fp}` })
    assert.equal(by('form').requestBody, `keep=%7e&token=${fp}`)
    assert.deepEqual(by('prg').responseHeaders, {
      location: `/inbox?token=${fp}&next=%2Fs%253Fv%253D${fp}`,
      'set-cookie': by('prg').responseHeaders!['set-cookie'],
    })
    assert.ok(by('prg').responseHeaders!['set-cookie']!.endsWith(`; Path=/, sid=${fp}; HttpOnly`))
    assert.equal(by('prg').responseBody, `<a href="/s/${fp}">open</a>`)
    assert.equal(by('query').path, `/s/${fp}`)
    assert.deepEqual(by('query').query, { token: fp })
    return fp
  }
  assert.notEqual(planesOf(TOKEN), planesOf(OTHER))
})

test('a value a host record keeps verbatim, a plain word and a bare decimal are sealed in their slot only', () => {
  const s = snapshotWith([
    {
      ...fact('{"owner":"alice_a1","label":"changeme","id":"1234567890"}', {}),
      requestHeaders: { cookie: 'user=alice_a1; pw=changeme; n=1234567890' },
      actorPersona: 'alice_a1',
    },
  ])
  const out = sanitizeKernelInputSnapshot(s).facts[0]!
  assert.deepEqual(JSON.parse(out.responseBody!), {
    ...{ owner: 'alice_a1', label: 'changeme', id: '1234567890' },
  })
  assert.match(
    out.requestHeaders!.cookie!,
    /^user=kis-fp-[0-9a-f]{16}; pw=kis-fp-[g-v]{16}; n=kis-fp-[0-9a-f]{16}$/,
  )
})

test('an empty credential stays empty and a scrub placeholder stays hidden', () => {
  const body = { secret: '', password: '[redacted]', csrf_token: '[redacted:csrf:s1:t#sha256-ab]' }
  const out = sanitizedFact({ ...fact(JSON.stringify(body), {}), responseJson: body })
  assert.deepEqual(out.responseJson, body)
  assert.deepEqual(JSON.parse(out.responseBody!), body)
})

test('a repeated query name survives capture -> sanitize -> JSON -> hydrate; a unique one stays a record', () => {
  const at = (exchangeId: string, seq: number, path: string, query: Record<string, string>) => ({
    ...{
      exchangeId,
      seq,
      path,
      query,
      origin: 'http://127.0.0.1:4000',
      method: 'GET',
      status: 200,
    },
    ...{ actorPersona: 'alice', actorTenant: 't-a', responseBody: '{}' },
  })
  const repeated = at('x2', 2, '/api/items?tag=a%2Db&tag=b&pwd=s3cr3t-a', {
    tag: 'b',
    pwd: 's3cr3t-a',
  })
  const input: TenancyCanaryInput = {
    ...{ mode: 'read', victimCanary: CANARY, hostMintLedger: [], anonExchanges: [] },
    victimSetupExchange: at('x1', 1, '/api/items', { tag: 'a' }),
    probeExchange: repeated,
    transcript: [],
    priorRunGrants: [],
  }
  const captured = captureTenancyCanarySnapshot(input, judgeRecordedTenancy(input))
  const [unique, lossy] = [captured.facts[0]!, captured.facts[1]!]
  assert.deepEqual([unique.query, unique.queryPairs], [{ tag: 'a' }, undefined])
  assert.equal(lossy.query, undefined)
  assert.deepEqual(lossy.queryPairs, [
    ['tag', 'a-b'],
    ['tag', 'b'],
    ['pwd', 's3cr3t-a'],
  ])
  const live = hydrateTenancyCanaryInput(captured).probeExchange
  assert.deepEqual([live.path, live.query], [repeated.path, repeated.query])

  const clean = sanitizeKernelInputSnapshot(captured)
  assert.ok(!JSON.stringify(clean).includes('s3cr3t-a'))
  const parsed = parseKernelInputSnapshot(JSON.stringify(clean))!
  const pwd = parsed.facts[1]!.queryPairs![2]![1]
  const replayed = hydrateTenancyCanaryInput(parsed).probeExchange
  assert.equal(replayed.path, `/api/items?tag=a%2Db&tag=b&pwd=${pwd}`)
  assert.deepEqual(replayed.query, { tag: 'b', pwd })
})
