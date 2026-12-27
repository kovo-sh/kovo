/**
 * @kernel QA-0B992CAB0 duplicate-key / duplicate-header sites (R3-05 rejecting pins + clean twins):
 *   - n9 `observed-operation.ts` (`sameEntryOperation` / `requestOperation`): a repeated query key, case-insensitive header
 *     name or urlencoded body key reads first-wins AND last-wins; the request names an observed operation only when every
 *     reading decodes to one operation (the codec's last-wins fold never stands in for a first-wins server's reading).
 *   - `tenancy-peer-midtier.ts` peer denial witness: the fact plane folds a repeated header name last-wins, so a witness
 *     (or probe) whose raw request headers repeat a case-insensitive name never binds principal / request plane.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  requestOperation,
  sameEntryOperation,
  sameRecordOperation,
  type RecordedStepEntry,
} from '../src/server/kernel/support/observed-operation.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4471'
const q = encodeURIComponent
const READ_DOC = 'query Me { me { id } }'
const WIPE_DOC = 'mutation Wipe { wipeLedger { ok } }'
const TWO_OPS = 'query A { a } query B { b }'
const FORM = 'application/x-www-form-urlencoded'

const entry = (
  pathAndQuery: string,
  o: { method?: string; headers?: Record<string, string>; body?: string } = {},
): RecordedStepEntry => ({
  origin: ORIGIN,
  step: {
    method: o.method ?? 'GET',
    pathAndQuery,
    requestHeaders: o.headers ?? {},
    ...(o.body === undefined ? {} : { requestBody: o.body }),
  },
})
const opKey = (e: RecordedStepEntry): string | null =>
  requestOperation({
    origin: ORIGIN,
    method: e.step.method,
    pathAndQuery: e.step.pathAndQuery ?? '/',
    requestHeaders: e.step.requestHeaders ?? null,
    requestBody: e.step.requestBody,
  })?.operationKey ?? null

test('n9: a repeated GraphQL query key whose readings name different operations binds nothing', () => {
  const read = entry(`/graphql?query=${q(READ_DOC)}`)
  // Last-wins (the codec) reads `Me`; a first-wins server runs the mutation.
  const smuggled = entry(`/graphql?query=${q(WIPE_DOC)}&query=${q(READ_DOC)}`)
  assert.equal(opKey(smuggled), null, 'the repeated query key is unobserved')
  assert.equal(sameEntryOperation(read, smuggled), false)
  assert.equal(sameEntryOperation(smuggled, smuggled), false, 'never agrees with itself')
  // Clean twin: the same operation without the repeat still binds.
  assert.equal(sameEntryOperation(read, entry(`/graphql?query=${q(READ_DOC)}`)), true)
  assert.match(opKey(read) ?? '', /gql:query:me$/)
  // A repeated selector (`operationName`) over a multi-operation document is the same fold.
  const doc = `/graphql?query=${q(TWO_OPS)}`
  assert.equal(
    sameEntryOperation(
      entry(`${doc}&operationName=A`),
      entry(`${doc}&operationName=B&operationName=A`),
    ),
    false,
  )
  assert.equal(
    sameEntryOperation(entry(`${doc}&operationName=A`), entry(`${doc}&operationName=A`)),
    true,
  )
})

test('n9: case-variant header names and urlencoded body keys read first-wins and last-wins too', () => {
  const doc = `/graphql?query=${q(READ_DOC)}`
  // `Upgrade` first-wins reads a WebSocket upgrade; the codec's comma join reads plain GraphQL.
  const upgraded = entry(doc, { headers: { Upgrade: 'websocket', upgrade: 'h2c' } })
  assert.equal(opKey(upgraded), null)
  assert.equal(sameEntryOperation(entry(doc), upgraded), false)
  const form = (body: string) =>
    entry('/graphql', { method: 'POST', headers: { 'content-type': FORM }, body })
  const plain = form(`query=${q(TWO_OPS)}&operationName=A`)
  assert.equal(
    sameEntryOperation(plain, form(`query=${q(TWO_OPS)}&operationName=B&operationName=A`)),
    false,
  )
  assert.equal(sameEntryOperation(plain, form(`query=${q(TWO_OPS)}&operationName=A`)), true)
  // sameRecordOperation (v8 host records) is the same predicate.
  assert.equal(
    sameRecordOperation(
      { method: 'GET', pathAndQuery: doc },
      { method: 'GET', pathAndQuery: `/graphql?query=${q(WIPE_DOC)}&query=${q(READ_DOC)}` },
    ),
    false,
  )
})

test('n9 clean twins: a repeat whose readings all agree still binds; an undecodable query never decodes', () => {
  // REST names method + path template: a repeated filter key or header changes no reading's operation.
  assert.equal(sameEntryOperation(entry('/api/items?tag=a'), entry('/api/items?tag=a&tag=b')), true)
  assert.equal(
    sameEntryOperation(
      entry('/api/items', { headers: { accept: 'application/json' } }),
      entry('/api/items', { headers: { Accept: 'text/html', accept: 'application/json' } }),
    ),
    true,
  )
  // A byte-identical repeat (both readings equal) binds.
  const doubled = `/graphql?query=${q(READ_DOC)}&query=${q(READ_DOC)}`
  assert.equal(sameEntryOperation(entry(`/graphql?query=${q(READ_DOC)}`), entry(doubled)), true)
  // A key that never decodes losslessly may hide a repeat from the lenient fold: unobserved.
  assert.equal(opKey(entry('/api/items?%zz=1')), null)
  assert.equal(opKey(entry('/api/items?%zz=1&%7Azz=2')), null)
  // A value that never decodes (a stray `%`) names no key, so it hides no repeat: still observed.
  assert.notEqual(opKey(entry('/api/items?q=50%')), null)
})

// ---------------------------------------------------------------------------------------------------------------------
// tenancy-peer-midtier: duplicate header names on the witness / probe
// ---------------------------------------------------------------------------------------------------------------------
const VC = 'kovo_tc_3c5e7a9b1d2f4068a1c3e5b7d9f0a2b4'
const MUT = 'kovo_tc_8e6c4a2f0d1b3957c5e7a9b1d3f5a7c9'
const OBJ = '/api/notes/7713'
const AUTH_A = 'Bearer qa0b-editor-a-0123456789'
const AUTH_B = 'Bearer qa0b-editor-b-0123456789'
const AUTH_C = 'Bearer qa0b-viewer-c-0123456789'
type Who = 'a' | 'b' | null

function ex(
  id: string,
  seq: number,
  who: Who,
  method: string,
  body: unknown,
  o: { status?: number; path?: string; req?: string; headers?: Record<string, string> } = {},
): TenancyCanaryExchange {
  const json = typeof body === 'string' ? undefined : body
  const auth = who === 'a' ? AUTH_A : who === 'b' ? AUTH_B : null
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path: o.path ?? OBJ,
    requestHeaders: o.headers ?? (auth ? { authorization: auth } : {}),
    ...(o.req === undefined ? {} : { requestBody: o.req }),
    status: o.status ?? 200,
    responseHeaders: { 'content-type': json === undefined ? 'text/plain' : 'application/json' },
    responseBody: json === undefined ? String(body) : JSON.stringify(json),
    ...(json === undefined ? {} : { responseJson: json }),
    actorPersona: who ? `editor_${who}` : null,
    actorTenant: who ? 'tenant-a' : null,
    actorRole: who ? 'editor' : null,
  }
}

/** editor_b writes MUT onto editor_a's note after a 403 read denial on that exact note (mid-tier peer write). */
function peerWrite(
  o: { witnessHeaders?: Record<string, string>; probeHeaders?: Record<string, string> } = {},
): string {
  const req = `{"text":"${MUT}"}`
  const mint = ex(
    'mint',
    1,
    'a',
    'POST',
    { id: 7713 },
    { path: '/api/notes', req: `{"text":"${VC}"}` },
  )
  const before = ex('before', 3, 'a', 'GET', { id: 7713, text: VC })
  const base = ex(
    'peer_list',
    5,
    'b',
    'GET',
    { items: [{ id: 9001, text: 'own' }] },
    { path: '/api/notes' },
  )
  const wit = ex(
    'wit',
    6,
    'b',
    'GET',
    { error: 'forbidden' },
    {
      status: 403,
      ...(o.witnessHeaders ? { headers: o.witnessHeaders } : {}),
    },
  )
  const alive = ex('alive', 7, 'a', 'GET', { id: 7713, text: VC })
  const probe = ex(
    'prb',
    10,
    'b',
    'PUT',
    { ok: true },
    {
      req,
      ...(o.probeHeaders ? { headers: o.probeHeaders } : {}),
    },
  )
  const after = ex('after', 11, 'a', 'GET', { id: 7713, text: MUT })
  const anon = ex('anon', 12, null, 'PUT', 'Unauthorized', { status: 401, req })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: VC,
    mutationCanary: MUT,
    peerIsolation: true,
    hostMintLedger: [
      {
        canary: VC,
        ownerPersona: 'editor_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'mint',
      },
      {
        canary: MUT,
        ownerPersona: 'editor_b',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    beforeReadExchange: before,
    attackerBaselineExchange: base,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [mint, base, wit, alive, anon],
  })
  return v.confirmed ? 'confirmed' : `authz_effect/${v.rejectedBy}`
}
const MISSING = 'tenancy_canary/missing_peer_isolation_denial_witness'
// FIX-QA-6BADE8AAD-BUILDER-LOWER-HEADERS: a header name repeated once case-folded now fails fact-graph integrity first.
const REPEATED_HEADER = 'tenancy_canary/transcript_integrity_failed'

test('midtier: a witness repeating a case-variant Authorization header never binds the probe principal', () => {
  assert.equal(peerWrite(), 'authz_effect/effect_policy_open', 'clean twin: one authorization line')
  // A first-wins server authenticated viewer_c; the fact plane keeps both copies and fails integrity closed.
  assert.equal(
    peerWrite({ witnessHeaders: { authorization: AUTH_C, Authorization: AUTH_B } }),
    'authz_effect/effect_policy_open',
  )
  // A repeated non-credential header (same value) is still a repeat: the plane is not lossless, fail closed.
  assert.equal(
    peerWrite({
      witnessHeaders: { authorization: AUTH_B, 'X-Workspace': 'w1', 'x-workspace': 'w1' },
    }),
    'authz_effect/effect_policy_open',
  )
})

test('midtier: a probe repeating a header name never confirms through the witness either', () => {
  // An earlier peer gate (the attacker baseline's request plane) also refuses it; either way it never confirms.
  assert.notEqual(
    peerWrite({ probeHeaders: { authorization: AUTH_C, Authorization: AUTH_B } }),
    'confirmed',
  )
  assert.equal(peerWrite({ probeHeaders: { authorization: AUTH_B } }), 'authz_effect/effect_policy_open')
})

test('QA-0B992CAB0 parity pins exist with their reviewed rejection signatures', () => {
  const root = join(import.meta.dirname, 'parity')
  for (const [id, signature] of [
    ['r305-qa-0b992cab0-observed-op-dup-key-fp', 'terminal_impact/terminal_impact_unproven'],
    ['r305-qa-0b992cab0-midtier-dup-header-fp', 'authz_effect/effect_policy_open'],
  ] as const) {
    const c = JSON.parse(readFileSync(join(root, 'corpus', `${id}.json`), 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
    }
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    const pin = JSON.parse(readFileSync(join(root, 'pin-signatures', `${id}.json`), 'utf8')) as {
      signature: string
    }
    assert.equal(pin.signature, signature)
  }
})
