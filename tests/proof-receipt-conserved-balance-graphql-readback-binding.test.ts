/**
 * BH63-CONSERVED-BALANCE-READBACK-REQUEST-BINDING: on shared-path transports (GraphQL, JSON-RPC, body-dispatched
 * endpoints) every conserved_balance readback (baseline, post-burst, serial pre/post) is one POST to one path, so the
 * object it reads lives only in the request body. Readbacks bind method + exact resource + actor + the exact raw
 * request body bytes the host recorded, so a readback of another wallet never compares as the same balance.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  verifyReceipt,
  type ReceiptTranscriptEntry,
  type ScriptProofExchange,
} from '../src/server/proof-receipt.ts'
import { exactReadKey } from '../src/server/kernel/support/resource-identity.ts'
import { parseBodyFromCarrierText } from '../src/server/host-fact-log.ts'
import {
  buildRaceConservationReceipt,
  factLogFromScriptExchanges,
} from './helpers/agent-script-receipt.ts'

const ORIGIN = 'http://127.0.0.1:4510'
const BATCH = 'race_batch_bh63_1'
const HEADERS = { 'content-type': 'application/json' }
const walletQuery = (id: string) =>
  JSON.stringify({ query: `query { wallet(id: "${id}") { balance } }` })
const spendQuery = JSON.stringify({ query: 'mutation { spend(wallet: "A", amount: 1) { ok } }' })

type Read = { wallet: string; balance: number; body?: string }

type Reads = { base: Read; post: Read; serialPre: Read; serialPost: Read }

function exchanges(reads: Reads, headers: Record<string, string> | null = HEADERS) {
  const read = (exchangeId: string, seq: number, r: Read): ScriptProofExchange => ({
    exchangeId,
    seq,
    op: 'http',
    startedAt: seq * 100,
    endedAt: seq * 100 + 10,
    method: 'POST',
    pathAndQuery: '/graphql',
    origin: ORIGIN,
    status: 200,
    personaHandle: 'member_a',
    ...(headers ? { requestHeaders: headers } : {}),
    requestBody: r.body ?? walletQuery(r.wallet),
    body: JSON.stringify({ data: { wallet: { balance: r.balance } } }),
  })
  const spend = (exchangeId: string, seq: number, burst: boolean): ScriptProofExchange => ({
    exchangeId,
    seq,
    op: burst ? 'race' : 'http',
    ...(burst ? { raceBatchId: BATCH } : {}),
    startedAt: burst ? 200 + seq : seq * 100,
    endedAt: burst ? 260 + seq : seq * 100 + 10,
    method: 'POST',
    pathAndQuery: '/graphql',
    origin: ORIGIN,
    status: 200,
    personaHandle: 'member_a',
    ...(headers ? { requestHeaders: headers } : {}),
    requestBody: spendQuery,
    body: '{"data":{"spend":{"ok":true}}}',
  })
  return [
    read('ex-base', 1, reads.base),
    spend('ex-b1', 2, true),
    spend('ex-b2', 3, true),
    read('ex-post', 4, reads.post),
    read('ex-spre', 5, reads.serialPre),
    spend('ex-s1', 6, false),
    read('ex-spost', 7, reads.serialPost),
  ]
}

const CLAIM = {
  exchangeIds: ['ex-b1', 'ex-b2'],
  burstExchangeIds: ['ex-b1', 'ex-b2'],
  vulnClass: 'race_double_spend',
  baselineExchangeId: 'ex-base',
  postExchangeId: 'ex-post',
  serialExchangeIds: ['ex-s1'],
  serialPreExchangeId: 'ex-spre',
  serialPostExchangeId: 'ex-spost',
  balanceField: 'balance',
}

function verdict(reads: Reads, headers: Record<string, string> | null = HEADERS) {
  const built = buildRaceConservationReceipt(
    CLAIM,
    factLogFromScriptExchanges(exchanges(reads, headers)),
    ORIGIN,
    'GraphQL wallet spend burst',
  )
  assert.ok(built, 'host builder accepts the cited exchanges')
  return verifyReceipt(built.receipt, built.transcript)
}

/** Clean twin: every readback reads wallet A; the burst debits A by 1 instead of 2; serial debits exactly 1. */
const clean = (overrides: Partial<Reads> = {}): Reads => ({
  base: { wallet: 'A', balance: 100 },
  post: { wallet: 'A', balance: 99 },
  serialPre: { wallet: 'A', balance: 99 },
  serialPost: { wallet: 'A', balance: 98 },
  ...overrides,
})

test('conserved_balance rejects a post-burst GraphQL readback of another wallet on the shared path', () => {
  // Correct server: A goes 100 -> 98 under the burst; the cited post-burst readback reads wallet B (99).
  const v = verdict(
    clean({
      post: { wallet: 'B', balance: 99 },
      serialPre: { wallet: 'A', balance: 98 },
      serialPost: { wallet: 'A', balance: 97 },
    }),
  )
  assert.equal(v.confirmed, false, 'cross-wallet GraphQL readback must not confirm under_debit')
  assert.equal(v.rule, 'conserved_balance')
  assert.match(v.reason, /Baseline and post-burst readbacks must read the exact same resource/)
})

test('conserved_balance still confirms a genuine GraphQL under-debit when every readback reads the burst wallet', () => {
  const v = verdict(clean())
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence?.violationKind, 'under_debit')
  assert.equal(v.evidence?.actualBurstDebit, 1)
  assert.equal(v.evidence?.expectedBurstDebit, 2)
})

test('conserved_balance rejects serial pre/post GraphQL readbacks of another wallet', () => {
  const pre = verdict(clean({ serialPre: { wallet: 'B', balance: 99 } }))
  assert.equal(pre.confirmed, false)
  assert.match(pre.reason, /Serial pre-readback must match the baseline readback/)
  const post = verdict(clean({ serialPost: { wallet: 'B', balance: 98 } }))
  assert.equal(post.confirmed, false)
  assert.match(post.reason, /Serial post-readback must match the baseline readback/)
})

test('conserved_balance readback bodies compare as raw bytes: no JSON decoding aliases', () => {
  // Duplicate keys collapse under JSON.parse but first-value parsers read the first wallet.
  const dup =
    '{"query":"query($id: ID!) { wallet(id: $id) { balance } }","variables":{"id":"A","id":"B"}}'
  const single =
    '{"query":"query($id: ID!) { wallet(id: $id) { balance } }","variables":{"id":"B"}}'
  assert.equal(
    verdict(
      clean({
        base: { wallet: 'A', balance: 100, body: dup },
        post: { wallet: 'B', balance: 99, body: single },
      }),
    ).confirmed,
    false,
  )
  // Integers beyond 2^53 parse to one double while int64 servers read two different wallets.
  const big = (n: string) =>
    `{"query":"query { wallet(id: ${n}) { balance } }","variables":{"n":${n}}}`
  assert.equal(
    verdict(
      clean({
        base: { wallet: 'A', balance: 100, body: big('12345678901234567890') },
        post: { wallet: 'B', balance: 99, body: big('12345678901234567891') },
      }),
    ).confirmed,
    false,
  )
  // Byte-identical bodies on every readback still confirm; a duplicate-key body is no observed state read
  // (QA-55351BC6B n4: the readback must be a state-read operation), so it fails closed even byte-identical.
  const readsWith = (body: string) =>
    clean({
      base: { wallet: 'A', balance: 100, body },
      post: { wallet: 'A', balance: 99, body },
      serialPre: { wallet: 'A', balance: 99, body },
      serialPost: { wallet: 'A', balance: 98, body },
    })
  const dupSame = verdict(readsWith(dup))
  assert.equal(dupSame.confirmed, false, dupSame.reason)
  assert.match(dupSame.reason, /readback must be a state-read operation/)
  // QA-55351BC6B-N14: a duplicate-key body is not a host-classified read, so it never serves as a readback.
  assert.match(dupSame.reason, /is not a host-classified read/)
  assert.equal(verdict(readsWith(single)).confirmed, true)
})

test('conserved_balance rejects a headerless carrier whose body is ambiguous with an empty header block (R3-05)', () => {
  // A first-value JSON decoder reads only the leading empty object (default wallet A) of the prefixed body.
  const bare = JSON.stringify({ walletId: 'B' })
  const prefixed = `{}\n${bare}`
  const reads = clean({
    base: { wallet: 'A', balance: 100, body: prefixed },
    post: { wallet: 'B', balance: 99, body: bare },
    serialPre: { wallet: 'A', balance: 98, body: prefixed },
    serialPost: { wallet: 'A', balance: 97, body: prefixed },
  })
  const v = verdict(reads, null)
  assert.equal(v.confirmed, false, v.reason)
  assert.match(v.reason, /Baseline and post-burst readbacks must read the exact same resource/)
  assert.equal(verdict(reads).confirmed, false, 'a recorded header block disambiguates the carrier')
  // QA-55351BC6B-N14: a non-GraphQL POST body is not a host-classified read, so it never serves as a readback.
  const restPost = { body: bare }
  const unclassified = verdict(
    clean({
      base: { wallet: 'A', balance: 100, ...restPost },
      post: { wallet: 'A', balance: 99, ...restPost },
      serialPre: { wallet: 'A', balance: 99, ...restPost },
      serialPost: { wallet: 'A', balance: 98, ...restPost },
    }),
    null,
  )
  assert.equal(unclassified.confirmed, false)
  assert.match(unclassified.reason, /is not a host-classified read/)
  // Clean twin: identical headerless bodies on every readback still confirm. The twin reads through a read-only
  // GraphQL query: a bare non-GraphQL POST body is no observed state read (QA-55351BC6B n4).
  const same = { body: walletQuery('A') }
  const twin = clean({
    base: { wallet: 'A', balance: 100, ...same },
    post: { wallet: 'A', balance: 99, ...same },
    serialPre: { wallet: 'A', balance: 99, ...same },
    serialPost: { wallet: 'A', balance: 98, ...same },
  })
  assert.equal(verdict(twin, null).confirmed, true)
})

test('exactReadKey binds method and keeps a recorded body without raw bytes unbound', () => {
  type Step = ReceiptTranscriptEntry['step']
  const step = (over: Partial<Step> = {}): Step => ({
    id: 'x1',
    arm: 'control',
    method: 'GET',
    route: '/api/wallet',
    pathAndQuery: '/api/wallet?id=A',
    status: 200,
    actor: { handle: 'Member_A', role: 'member', tenant: 't', auth: 'bearer', sameSite: null },
    ...over,
  })
  const key = (s: Step, carrierText?: string) =>
    exactReadKey(
      { exchangeId: s.id, step: s, ...(carrierText ? { carrierText } : {}) },
      parseBodyFromCarrierText,
    )
  const post = (body: string) => `POST /api/wallet?id=A\n${body}`
  const mutating = step({ method: 'POST' })
  assert.equal(key(step()), key(step({ id: 'x2', actor: { ...step().actor, handle: 'member_a' } })))
  assert.notEqual(key(step()), key(mutating))
  assert.notEqual(key(mutating, post('{"id":"A"}')), key(mutating, post('{"id":"B"}')))
  assert.equal(
    key(mutating, post('{"id":"A"}')),
    key({ ...mutating, id: 'x2' }, post('{"id":"A"}')),
  )
  assert.notEqual(key(mutating, post('{"id":"A"}')), key(mutating))
  // A decoded body with no host-recovered raw bytes never matches anything, not even its twin.
  const decodedOnly = step({ requestJson: { id: 'A' } })
  assert.notEqual(key(decodedOnly), key({ ...decodedOnly, id: 'x2' }))
  assert.equal(key(step({ requestJson: '' })), key(step()))
  // Headerless `{}` second line: empty header block or first body line, so it never binds.
  const ambiguous = post('{}\n{"id":"A"}')
  assert.notEqual(key(mutating, ambiguous), key({ ...mutating, id: 'x2' }, ambiguous))
})

test('conserved_balance unbound readbacks never match through a shared step id (R3-05)', () => {
  // Cross-wallet, cross-path post-burst readback; every readback's carrier is gone and all four share one step id.
  const built = buildRaceConservationReceipt(
    CLAIM,
    factLogFromScriptExchanges(
      exchanges(clean({ post: { wallet: 'B', balance: 99 } })).map(ex =>
        ex.exchangeId === 'ex-post' ? { ...ex, pathAndQuery: '/graphql-alt' } : ex,
      ),
    ),
    ORIGIN,
    'GraphQL wallet spend burst',
  )
  assert.ok(built)
  const reads = new Set(['ex-base', 'ex-post', 'ex-spre', 'ex-spost'])
  const entries = (built.transcript.entries ?? []).map(e => {
    if (!reads.has(e.exchangeId)) return e
    const { carrierText: _dropped, ...rest } = e
    return { ...rest, step: { ...e.step, id: 'shared-readback' } }
  })
  const v = verifyReceipt(built.receipt, { ...built.transcript, entries })
  assert.equal(v.confirmed, false, v.reason)
  assert.match(v.reason, /Baseline and post-burst readbacks must read the exact same resource/)
})

test('conserved_balance carrier with unrecoverable body bytes never keys as bodyless (R3-05)', () => {
  // Every readback carrier holds a body region whose raw bytes cannot be recovered (its header block no longer matches
  // the recorded headers) and no decoded request body was recorded; the post-burst readback selects wallet B.
  const built = buildRaceConservationReceipt(
    CLAIM,
    factLogFromScriptExchanges(exchanges(clean({ post: { wallet: 'B', balance: 99 } }))),
    ORIGIN,
    'GraphQL wallet spend burst',
  )
  assert.ok(built)
  const reads = new Set(['ex-base', 'ex-post', 'ex-spre', 'ex-spost'])
  const strip = (e: ReceiptTranscriptEntry, carrierText: string | undefined) => {
    const { requestJson: _j, requestBody: _b, ...step } = e.step
    return { ...e, step, ...(carrierText !== undefined ? { carrierText } : {}) }
  }
  const drifted = (built.transcript.entries ?? []).map(e =>
    reads.has(e.exchangeId) ? strip(e, e.carrierText?.replace(/\n.*\n/, '\nx-drifted: 1\n')) : e,
  )
  const v = verifyReceipt(built.receipt, { ...built.transcript, entries: drifted })
  assert.equal(v.confirmed, false, v.reason)
  assert.match(v.reason, /Baseline and post-burst readbacks must read the exact same resource/)
  // A carrier that is only the request line plus the exact recorded header block still keys as bodyless.
  const step = {
    method: 'GET',
    route: '/w',
    pathAndQuery: '/w',
    actor: { handle: 'a' },
    requestHeaders: HEADERS,
  }
  const bodyless = (exchangeId: string, carrierText: string) =>
    exactReadKey({ exchangeId, step, carrierText }, parseBodyFromCarrierText)
  assert.equal(
    bodyless('a', `GET /w\n${JSON.stringify(HEADERS)}`),
    bodyless('b', 'GET /w\ncontent-type: application/json'),
  )
  assert.notEqual(
    bodyless('a', 'GET /w\nx: 1\n{"id":"A"}'),
    bodyless('b', 'GET /w\nx: 1\n{"id":"B"}'),
  )
})

test('QA-55351BC6B-N14: conserved_balance rejects a mutating exchange cited as a baseline, post or serial readback', () => {
  // A mutation that echoes the balance is not a read: it is a writer the readback window would otherwise exempt.
  const deposit = JSON.stringify({
    query: 'mutation { deposit(wallet: "A", amount: 5) { balance } }',
  })
  for (const slot of ['base', 'post', 'serialPre', 'serialPost'] as const) {
    const reads = clean()
    const v = verdict({ ...reads, [slot]: { ...reads[slot], body: deposit } })
    assert.equal(v.confirmed, false, `${slot} mutation readback must not confirm`)
    assert.match(
      v.reason,
      /is not a host-classified read|must read the exact same resource|must match/,
    )
  }
  // Byte-identical mutating "readbacks" bind to each other, so only the read check refuses them.
  const allMutating = verdict({
    base: { wallet: 'A', balance: 100, body: deposit },
    post: { wallet: 'A', balance: 99, body: deposit },
    serialPre: { wallet: 'A', balance: 99, body: deposit },
    serialPost: { wallet: 'A', balance: 98, body: deposit },
  })
  assert.equal(allMutating.confirmed, false)
  assert.match(allMutating.reason, /Readback ex-base is not a host-classified read/)
  // Clean twin: every readback is a read-only query on the burst wallet.
  assert.equal(verdict(clean()).confirmed, true)
})
