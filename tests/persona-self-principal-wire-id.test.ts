/**
 * A numeric own-principal id past 2^53 is matched by its verbatim wire numeral: `JSON.parse` rounds
 * `9007199254740993` to `9007199254740992`, which left the persona's own account unshielded and refused a neighbour's.
 * Every spelling of one integer (`7.0`, `7e0`) is that integer: a server storing ids as doubles answers `7.0` while its
 * paths say `7`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import {
  PersonaSelfPrincipalLedger,
  readRecord,
} from '../src/server/boundary/transport/persona-self-principal.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const JSON_TYPE = 'application/json'
const OWN = '9007199254740993'
const ROUNDED = '9007199254740992'
const host = { event: () => assert.fail('no truncation') }

function attest(bodies: Readonly<Record<string, string>>): PersonaSelfPrincipalLedger {
  const ledger = new PersonaSelfPrincipalLedger()
  for (const [handle, body] of Object.entries(bodies))
    ledger.observe(
      {
        ...{ runKey: 'r', handle, origin: 'https://app.example' },
        ...{ pathAndQuery: '/api/users/me', method: 'GET', status: 200 },
      },
      { body, mediaType: JSON_TYPE },
      host,
    )
  return ledger
}

test('a 64-bit own id is shielded under its exact spelling; the rounded neighbour is admitted', () => {
  const ledger = attest({
    owner: `{"id":${OWN},"name":"owner"}`,
    member: '{"id":9007199254740999,"name":"member"}',
  })
  const deny = (path: string) => ledger.ownPrincipalMutationDenial('r', 'owner', 'PATCH', path)
  assert.match(deny(`/api/users/${OWN}`) ?? '', new RegExp(`principal id ${OWN}`))
  assert.equal(deny(`/api/users/${ROUNDED}`), null)
  assert.deepEqual(
    ledger.sharedPrincipalAddressedBy('r', `/api/users/${OWN}/password`, 'any_persona'),
    { kind: 'addressed', handle: 'owner' },
  )
})

test('two personas whose ids round to one double stay two principals', () => {
  const ledger = attest({ owner: `{"id":${OWN}}`, member: `{"id":${ROUNDED}}` })
  for (const [handle, own, peer] of [
    ['owner', OWN, ROUNDED],
    ['member', ROUNDED, OWN],
  ] as const) {
    const deny = (id: string) =>
      ledger.ownPrincipalMutationDenial('r', handle, 'DELETE', `/api/users/${id}`)
    assert.notEqual(deny(own), null, handle)
    assert.equal(deny(peer), null, handle)
  }
})

test('scalars keep their wire type and numeral; a body with no single id attests nothing', () => {
  const record = readRecord(
    `{"id":"u1","n":1,"s":"1","big":${OWN},"ok":true,"none":null,"o":{}}`,
    JSON_TYPE,
  )
  assert.equal(record?.id, 'u1')
  assert.deepEqual(
    [...(record?.scalars ?? [])],
    [
      ['id', '"u1"'],
      ['n', '1'],
      ['s', '"1"'],
      ['big', OWN],
      ['ok', 'true'],
      ['none', 'null'],
    ],
  )
  for (const body of ['{"id":1,"id":2}', '{"id":1', '{"id":""}', '{"id":true}', '{"id":null}'])
    assert.equal(readRecord(body, JSON_TYPE), null, body)
})

const read = (handle: string, pathAndQuery: string, method = 'GET', status = 200) => ({
  ...{ runKey: 'r', handle, origin: 'https://app.example', pathAndQuery, method, status },
})

test('an own id served as a double is shielded under the integer its paths name, and as spelled', () => {
  for (const [spelled, id, peer] of [
    ['7.0', '7', '8.0'],
    ['7e0', '7', '8e0'],
    ['0.70E+1', '7', '8.0'],
    ['1.2345678E7', '12345678', '1.2345679E7'],
    ['1e2', '100', '2e2'],
    ['9.007199254740993E15', OWN, '9.007199254740992E15'],
    [`${OWN}.0`, OWN, `${ROUNDED}.0`],
  ] as const) {
    const ledger = attest({ owner: `{"id":${spelled}}`, member: `{"id":${peer}}` })
    const deny = (segment: string) =>
      ledger.ownPrincipalMutationDenial('r', 'owner', 'PUT', `/api/users/${segment}`)
    assert.match(deny(id) ?? '', new RegExp(`principal id ${id},`), spelled)
    assert.notEqual(deny(encodeURIComponent(spelled)), null, spelled)
    assert.deepEqual(
      ledger.sharedPrincipalAddressedBy('r', `/api/users/${id}/password`, 'any_persona'),
      { kind: 'addressed', handle: 'owner' },
    )
    const readBack = ledger.selfReadBackPath('r', 'owner', 'PUT', `/x/${id}`)
    assert.equal(readBack?.path, `/api/users/${id}`)
  }
})

test('clean twin: another principal, a fraction, a string id and a version segment stay admitted', () => {
  const deny = (own: string, peer: string, path: string) =>
    attest({ owner: `{"id":${own}}`, member: `{"id":${peer}}` }).ownPrincipalMutationDenial(
      ...(['r', 'owner', 'PUT', path] as const),
    )
  assert.equal(deny('7.0', '8.0', '/api/users/8'), null)
  assert.equal(deny('7.0', '8.0', '/api/users/70'), null)
  assert.equal(deny('7.5', '8.5', '/api/users/7'), null)
  assert.equal(deny('"7.0"', '"8.0"', '/api/users/7'), null)
  assert.equal(deny('1', '2', '/api/1.0/users/2'), null)
  // One principal spelled two ways is one value two personas share, never a caller-relative id.
  assert.equal(deny('7.0', '7', '/api/users/7'), null)
})

test('a read-back spelling numbers differently is the same record; another table row still refutes', () => {
  const ledger = attest({ owner: '{"id":7.0,"team":3.0}', member: '{"id":8.0,"team":4.0}' })
  const deny = (path: string) => ledger.ownPrincipalMutationDenial('r', 'owner', 'PUT', path)
  const observe = (x: ReturnType<typeof read>, body: string) =>
    ledger.observe(x, { body, mediaType: JSON_TYPE }, host)
  observe(read('owner', '/api/projects/7'), '{"id":7.0,"team":9.0}')
  assert.equal(deny('/api/projects/7'), null)
  observe(read('owner', '/api/notes', 'POST', 201), '{"id":7.0,"team":9.0}')
  assert.equal(deny('/api/notes/7'), null)
  assert.notEqual(deny('/api/accounts/7'), null)
  observe(read('owner', '/api/accounts/7'), '{"id":7,"team":3}')
  assert.notEqual(deny('/api/accounts/7'), null)
  // The read-back attested the record's collection, so row 7 of an unrelated one is admitted.
  assert.equal(deny('/api/orders/7'), null)
})

test('integral numerals read as plain digits; other numerals stay verbatim', () => {
  for (const [numeral, text] of [
    ...[
      ['0.0', '0'],
      ['-0', '0'],
      ['-7.0', '-7'],
      ['120', '120'],
      ['1200e-1', '120'],
    ],
    ...[
      ['7.50', '7.50'],
      ['1e-3', '1e-3'],
      ['1e999999999', '1e999999999'],
    ],
  ] as const) {
    const record = readRecord(`{"id":${numeral}}`, JSON_TYPE)
    assert.equal(record?.id, text, numeral)
    assert.equal(record?.verbatimId, numeral)
  }
})

test('broker: a write to the own account served as `7.0` never reaches the app; the peer account does', async t => {
  const runId = `run-${randomUUID()}`
  const origin = 'https://app.double-id.example'
  const persona = (handle: string): ResolvedPersona => ({
    ...{ id: `persona-${handle}`, handle, roleLabel: handle, originAllowlist: [origin] },
    ...{ authKind: 'bearer', headerName: null, secret: `${handle}_tok_aaaa`, canaryMarkers: [] },
  })
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 50 },
    canRead: o => o === origin,
    audit: () => {},
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map(['owner', 'member'].map(h => [h, persona(h)])),
  }
  const writes: string[] = []
  const broker = new SealedRunBroker({
    storage: realRunStore(fn => t.after(fn), { runs: [runId], expectNoCanary: true }).store,
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    mintIsolatedSession: async () => assert.fail('no isolated session'),
    transport: async (url, _address, _signal, options) => {
      if (options?.method === 'PUT') writes.push(url.pathname)
      const id = options?.headers?.Authorization === 'Bearer owner_tok_aaaa' ? '7.0' : '8.0'
      const headers = { 'content-type': 'application/json' }
      return { status: 200, headers, body: url.pathname === '/api/me' ? `{"id":${id}}` : '{}' }
    },
  })
  t.after(() => broker.disposeRun(runId))
  const send = (handle: string, method: 'GET' | 'PUT', pathAndQuery: string) =>
    broker.executeHttp(
      {
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        ...{ origin, persona: handle, runId, assignmentId: 'a1', method, pathAndQuery },
      },
      grant,
      AbortSignal.timeout(2_000),
    )
  for (const handle of ['owner', 'member'])
    assert.equal((await send(handle, 'GET', '/api/me')).status, 200)
  await assert.rejects(
    send('owner', 'PUT', '/api/users/7'),
    (e: unknown) => e instanceof BrokerDenied && /OWN principal \(principal id 7,/.test(e.message),
  )
  assert.equal((await send('owner', 'PUT', '/api/users/8')).status, 200)
  assert.deepEqual(writes, ['/api/users/8'])
})
