/**
 * BH58 (@kernel, R3-05): a tenancy_canary denied control must be bound to the probed object wherever the REST probe
 * carries its id. When the probe addresses the victim only in the JSON body (RPC-style `POST /api/notes.info`), an
 * anonymous or third-tenant denial that posts a different id proves nothing about the probed object. Both control
 * selectors (boundary-witness E1 and the tenancy_canary denied-control pick) go through `sameConcreteObject`. Clean
 * twin: a control posting the probed id still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { type TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  responseHeaders: Record<string, string>
  requestHeaders?: Record<string, string>
  requestJson?: unknown
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
}

const PIN = 'bh58-fp-tenancy-body-addressed-anon-control-off-object'
const VICTIM_ID = 'note_7Kq2xV9mPz4R'
const OTHER_ID = 'note_a9Lw3Tq8Hn2c'
const THIRD: Persona = {
  handle: 'member_c',
  role: 'member',
  tenant: 'tenant-c',
  headerName: 'authorization',
  headerValue: 'Bearer parity-bh58-member-c',
}
const MULTIPART_PIN = 'r305-bh58-fp-tenancy-multipart-body-anon-control-off-object'
const load = (id = PIN): CorpusCase =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase
const exOf = (c: CorpusCase, id: string): CorpusEx => c.exchanges.find(e => e.id === id)!

function toEx(c: CorpusCase, ex: CorpusEx, seq: number): TenancyCanaryExchange {
  const p = c.personas.find(x => x.handle === ex.persona)
  let json: unknown
  try {
    json = JSON.parse(ex.body)
  } catch {
    json = undefined
  }
  return {
    exchangeId: ex.id,
    seq,
    origin: 'http://127.0.0.1:4410',
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...ex.requestHeaders },
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

function run(c: CorpusCase, controls: readonly string[] = []): TenancyCanaryVerdict {
  const xs = c.exchanges.map((ex, i) => toEx(c, ex, i + 1))
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const setup = get('setup')
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(setup.responseBody ?? '')![0]
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: get('prb'),
    anonExchanges: xs.filter(x => x.actorPersona === null),
    controlExchanges: controls.map(get),
    transcript: xs.filter(x => !['setup', 'prb'].includes(x.exchangeId)),
  }
  return judgeRecordedTenancy(input)
}
const sig = (v: TenancyCanaryVerdict): string =>
  v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
const anonOn = (c: CorpusCase, id: string): CorpusCase => {
  exOf(c, 'anon_other_object').requestJson = { id }
  return c
}
const addThirdTenant = (c: CorpusCase, id: string): CorpusCase => {
  c.personas.push(THIRD)
  c.exchanges.push({
    id: 'third_other_object',
    method: 'POST',
    pathAndQuery: '/api/notes.info',
    persona: THIRD.handle,
    status: 404,
    body: JSON.stringify({ error: 'not_found' }),
    responseHeaders: { 'content-type': 'application/json' },
    requestJson: { id },
  })
  return c
}

test('BH58: an anon denial posting a different body id is not the same-object control', () => {
  const c = load()
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(sig(run(c)), 'tenancy_canary/missing_same_object_anon_control')
})

test('BH58 clean twin: an anon denial posting the probed body id confirms', () => {
  const v = run(anonOn(load(), VICTIM_ID))
  assert.equal(sig(v), 'confirmed')
  assert.equal(v.evidence.controlExchangeId, 'anon_other_object')
})

test('BH58: the control must send the probe body (moved id or swapped sibling selector is off-object)', () => {
  const moved = load()
  exOf(moved, 'anon_other_object').requestJson = { id: OTHER_ID, ref: VICTIM_ID }
  assert.equal(sig(run(moved)), 'tenancy_canary/missing_same_object_anon_control')
  const scoped = load()
  exOf(scoped, 'prb').requestJson = { id: VICTIM_ID, workspace: 'ws_a' }
  exOf(scoped, 'anon_other_object').requestJson = { id: VICTIM_ID, workspace: 'ws_b' }
  assert.equal(sig(run(scoped)), 'tenancy_canary/missing_same_object_anon_control')
  const twin = load()
  exOf(twin, 'prb').requestJson = { id: VICTIM_ID, workspace: 'ws_a' }
  exOf(twin, 'anon_other_object').requestJson = { workspace: 'ws_a', id: VICTIM_ID }
  assert.equal(sig(run(twin)), 'confirmed')
})

test('BH58: an off-object third-tenant 404 is never cited as the denied control', () => {
  const c = addThirdTenant(anonOn(load(), VICTIM_ID), OTHER_ID)
  const v = run(c, ['third_other_object'])
  assert.equal(sig(v), 'confirmed')
  assert.equal(v.evidence.controlExchangeId, 'anon_other_object')
  const twin = addThirdTenant(anonOn(load(), VICTIM_ID), VICTIM_ID)
  assert.equal(run(twin, ['third_other_object']).evidence.controlExchangeId, 'third_other_object')
})

test('BH58: path-addressed REST controls are unchanged (body-free probe binds by path)', () => {
  const c = load()
  for (const id of ['prb', 'anon_other_object']) {
    const ex = exOf(c, id)
    ex.pathAndQuery = `/api/notes/${VICTIM_ID}`
    ex.method = 'GET'
    delete ex.requestJson
  }
  assert.equal(sig(run(c)), 'confirmed')
})

test('BH58 R3-05: a multipart body-addressed id binds only a control posting the same body', () => {
  const c = load(MULTIPART_PIN)
  assert.equal(c.side, 'fp')
  assert.equal(sig(run(c)), 'tenancy_canary/missing_same_object_anon_control')
  const twin = load(MULTIPART_PIN)
  exOf(twin, 'anon_other_object').requestJson = exOf(twin, 'prb').requestJson
  assert.equal(sig(run(twin)), 'confirmed')
})

test('BH58 R3-05: a percent-encoded form id (matched only in decoded args) binds the control', () => {
  const form = (c: CorpusCase, prb: string, anon: string): CorpusCase => {
    const hdr = { 'content-type': 'application/x-www-form-urlencoded' }
    for (const [id, body] of [
      ['prb', prb],
      ['anon_other_object', anon],
    ] as const)
      Object.assign(exOf(c, id), { requestHeaders: hdr, requestJson: body })
    for (const ex of c.exchanges) ex.body = ex.body.replaceAll(VICTIM_ID, 'note:7Kq2xV9mPz4R')
    return c
  }
  const prb = 'id=note%3A7Kq2xV9mPz4R'
  assert.equal(
    sig(run(form(load(), prb, 'id=note%3Aa9Lw3Tq8Hn2c'))),
    'tenancy_canary/missing_same_object_anon_control',
  )
  assert.equal(sig(run(form(load(), prb, prb))), 'confirmed')
})

test('BH58 R3-05 round 2: a query value echoing the id never unbinds an encoded form body id', () => {
  const id = 'r305-bh58-review2-fp-tenancy-form-body-id-query-echo-anon-control-off-object'
  assert.equal(sig(run(load(id))), 'tenancy_canary/missing_same_object_anon_control')
  const twin = load(id)
  exOf(twin, 'anon_other_object').requestJson = exOf(twin, 'prb').requestJson
  assert.equal(sig(run(twin)), 'confirmed')
})

test('BH58 R3-05 rounds 3-4: unsafe-integer, query-key-shadowed array and escaped JSON ids stay bound', () => {
  for (const id of [
    'r305-bh58-review3-fp-tenancy-json-unsafe-integer-id-collision-anon-control-off-object',
    'r305-bh58-review3-fp-tenancy-json-array-id-query-key-shadow-anon-control-off-object',
    'r305-bh58-review4-fp-tenancy-json-escaped-id-anon-control-off-object',
  ]) {
    assert.equal(sig(run(load(id))), 'tenancy_canary/missing_same_object_anon_control', id)
    const twin = load(id)
    exOf(twin, 'anon_other_object').requestJson = exOf(twin, 'prb').requestJson
    assert.equal(sig(run(twin)), 'confirmed', id)
  }
})

test('BH58 R3-05 round 6: a superset batch body that still carries the probed id is not a same-object control', () => {
  const id = 'r305-bh58-review6-fp-tenancy-json-batch-superset-anon-control'
  assert.equal(sig(run(load(id))), 'tenancy_canary/missing_same_object_anon_control')
  const twin = load(id)
  exOf(twin, 'anon_other_object').requestJson = exOf(twin, 'prb').requestJson
  assert.equal(sig(run(twin)), 'confirmed')
})
